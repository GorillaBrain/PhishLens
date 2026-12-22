"""
PhishLens URL Analysis Engine.

A transparent, rule-based heuristic analyser that inspects URL *structure*
to estimate phishing risk.  It never fetches or renders the target page.

Every rule is a standalone function that receives parsed URL components and
returns an optional ``Finding``.  Scores from all triggered rules are summed
and capped at 100.
"""

from __future__ import annotations

import ipaddress
import re
import string
from typing import Optional
from urllib.parse import unquote, urlparse

try:
    from .domains import SUSPICIOUS_TLDS, find_impersonation, official_brand, registered_domain, sign_in_words
    from .models import Finding, HeuristicResult, URLComponents
except ImportError:
    from domains import SUSPICIOUS_TLDS, find_impersonation, official_brand, registered_domain, sign_in_words
    from models import Finding, HeuristicResult, URLComponents

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

URL_SHORTENER_DOMAINS: set[str] = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "short.io", "tiny.cc",
    "cutt.ly", "bl.ink", "lnkd.in", "rb.gy",
}

SUSPICIOUS_PATH_SEGMENTS: set[str] = {
    "login", "signin", "verify", "secure", "account",
    "update", "confirm", "banking", "credential", "password",
    "wallet",
}

# Characters in the range %00–%1F and %7F (C0 controls + DEL) are suspicious
# when present in a URL.
_CONTROL_CHAR_RE = re.compile(r"%(?:0[0-9a-fA-F]|1[0-9a-fA-F]|7[fF])")

# Detect potential double-encoding, e.g. %252F (%25 = literal %)
_DOUBLE_ENCODE_RE = re.compile(r"%25[0-9a-fA-F]{2}")

# Homograph / confusable character ranges (subset – Latin look-alikes from
# Cyrillic, Greek, etc.)
_HOMOGRAPH_RE = re.compile(
    r"[\u0400-\u04FF"   # Cyrillic
    r"\u0370-\u03FF"    # Greek
    r"\u0250-\u02AF"    # IPA Extensions
    r"\u1D00-\u1D7F"    # Phonetic Extensions
    r"\u1E00-\u1EFF"    # Latin Extended Additional
    r"\uFF00-\uFFEF]",  # Fullwidth forms
)


# ---------------------------------------------------------------------------
# Helper: extract URL components
# ---------------------------------------------------------------------------

def extract_url_components(url: str) -> URLComponents:
    """Parse a URL string into its structural components."""
    parsed = urlparse(url)
    return URLComponents(
        scheme=parsed.scheme or "",
        hostname=parsed.hostname or "",
        port=parsed.port,
        path=parsed.path or "/",
        query_present=bool(parsed.query),
        fragment_present=bool(parsed.fragment),
    )


# ---------------------------------------------------------------------------
# Helpers: hostname
# ---------------------------------------------------------------------------

_registered_domain = registered_domain


def _is_ip_address(hostname: str) -> bool:
    """Return True if *hostname* is an IPv4 or IPv6 literal."""
    # Strip brackets that urlparse keeps for IPv6
    clean = hostname.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Individual rules
# ---------------------------------------------------------------------------

def scheme_check(parsed, hostname: str, url: str) -> Optional[Finding]:
    """Flag HTTP (non-encrypted) URLs."""
    if parsed.scheme == "http":
        return Finding(
            id="http_scheme",
            title="Insecure HTTP connection",
            description=(
                "This URL uses plain HTTP instead of HTTPS. Data sent to this "
                "site could be intercepted. Note: HTTPS alone does not guarantee "
                "a site is trustworthy."
            ),
            severity="medium",
            score_impact=15,
        )
    return None


def ip_address_check(parsed, hostname: str, url: str) -> Optional[Finding]:
    """Flag URLs that use a raw IP address instead of a domain name."""
    if hostname and _is_ip_address(hostname):
        return Finding(
            id="ip_address",
            title="IP address used instead of domain name",
            description=(
                "The URL targets a raw IP address rather than a human-readable "
                "domain. Legitimate services almost always use domain names."
            ),
            severity="high",
            score_impact=25,
        )
    return None


def suspicious_tld_check(parsed, hostname: str, url: str) -> Optional[Finding]:
    """Flag TLDs that are disproportionately abused in phishing campaigns."""
    if not hostname or _is_ip_address(hostname):
        return None
    parts = hostname.rstrip(".").split(".")
    if len(parts) >= 2:
        tld = "." + parts[-1].lower()
        if tld in SUSPICIOUS_TLDS:
            return Finding(
                id="suspicious_tld",
                title=f"Frequently-abused TLD ({tld})",
                description=(
                    f"The domain uses the '{tld}' top-level domain which is "
                    "statistically overrepresented in phishing campaigns. "
                    "Many legitimate sites also use these TLDs, so this is a "
                    "weak signal on its own."
                ),
                severity="low",
                score_impact=8,
            )
    return None


def url_length_check(parsed, hostname: str, url: str) -> Optional[Finding]:
    """Flag excessively long URLs."""
    length = len(url)
    if length > 150:
        return Finding(
            id="url_length",
            title="Extremely long URL",
            description=(
                f"This URL is {length} characters long. Very long URLs are "
                "sometimes used to hide suspicious content from the user. "
                "However, long URLs are not inherently malicious."
            ),
            severity="medium",
            score_impact=15,
        )
    if length > 100:
        return Finding(
            id="url_length",
            title="Very long URL",
            description=(
                f"This URL is {length} characters long. Moderately long URLs "
                "can be used to obscure malicious paths or parameters."
            ),
            severity="medium",
            score_impact=10,
        )
    if length > 75:
        return Finding(
            id="url_length",
            title="Somewhat long URL",
            description=(
                f"This URL is {length} characters long, which is longer than "
                "typical. This alone is a very weak indicator."
            ),
            severity="low",
            score_impact=5,
        )
    return None


def subdomain_depth_check(parsed, hostname: str, url: str) -> Optional[Finding]:
    """Flag domains with more than 3 subdomain levels."""
    if not hostname or _is_ip_address(hostname):
        return None
    # Everything in front of the registered domain
    depth = hostname.rstrip(".").count(".") - registered_domain(hostname).count(".")
    if depth > 3:
        return Finding(
            id="subdomain_depth",
            title=f"Excessive subdomain depth ({depth} levels)",
            description=(
                "The domain has an unusually deep subdomain hierarchy, which "
                "can be used to impersonate a legitimate site (e.g. "
                "login.secure.bank.evil.com)."
            ),
            severity="medium",
            score_impact=15,
        )
    return None


def at_symbol_check(parsed, hostname: str, url: str) -> Optional[Finding]:
    """Flag an @ before the hostname, which hides the real destination.

    An @ later in the URL is harmless (``medium.com/@someone``).
    """
    if "@" in parsed.netloc:
        return Finding(
            id="at_symbol",
            title="@ symbol in URL",
            description=(
                "The URL contains an '@' character. In many browsers, "
                "everything before the '@' is treated as credentials, and the "
                "real destination is after it. This is a classic phishing trick."
            ),
            severity="high",
            score_impact=20,
        )
    return None


def url_shortener_check(parsed, hostname: str, url: str) -> Optional[Finding]:
    """Flag known URL shortener services that obscure the real destination."""
    if hostname and hostname.lower() in URL_SHORTENER_DOMAINS:
        return Finding(
            id="url_shortener",
            title="URL shortener detected",
            description=(
                f"The domain '{hostname}' is a URL shortening service. "
                "Shortened URLs hide the true destination, which is commonly "
                "exploited in phishing."
            ),
            severity="medium",
            score_impact=15,
        )
    return None


def suspicious_chars_check(parsed, hostname: str, url: str) -> Optional[Finding]:
    """Flag control characters, double-encoding, and homograph characters."""
    reasons: list[str] = []

    if _CONTROL_CHAR_RE.search(url):
        reasons.append("encoded control characters (e.g. %00–%1F, %7F)")

    if _DOUBLE_ENCODE_RE.search(url):
        reasons.append("possible double-encoding (e.g. %252F)")

    # Hostname only: pages in Russian, Greek or Vietnamese have these letters in the path.
    if _HOMOGRAPH_RE.search(unquote(hostname)):
        reasons.append("look-alike Unicode characters in the domain")

    if reasons:
        return Finding(
            id="suspicious_chars",
            title="Suspicious characters in URL",
            description=(
                "The URL contains: " + "; ".join(reasons) + ". "
                "These techniques can trick users into visiting a different "
                "site than they expect."
            ),
            severity="medium",
            score_impact=12,
        )
    return None


# kind -> (severity, score, what we saw)
_IMPERSONATION: dict[str, tuple[str, int, str]] = {
    "address": ("critical", 65, "The real {brand} address ('{seen}') is placed inside a different site's address."),
    "misspelled": ("critical", 55, "'{seen}' is a disguised or misspelled version of {brand}."),
    "name": ("high", 45, "The domain uses the {brand} name ('{seen}') but isn't one of the {brand} sites PhishLens knows."),
    "subdomain": ("high", 45, "{brand} is named at the start of the address ('{seen}')."),
    "path": ("high", 25, "{brand} is named after the slash ('{seen}') next to sign-in words."),
}


def _impersonation(parsed, hostname: str):
    return find_impersonation(
        hostname, parsed.path or "", parsed.username or "", _is_ip_address(hostname)
    )


def brand_impersonation_check(parsed, hostname: str, url: str) -> Optional[Finding]:
    """Flag addresses that borrow a well-known company's name."""
    hit = _impersonation(parsed, hostname)
    if hit is None:
        return None
    severity, score, seen = _IMPERSONATION[hit.kind]
    if hit.kind == "subdomain" and not sign_in_words(hostname) and not sign_in_words(parsed.path or ""):
        # e.g. maybank.jobs-portal.com: often a supplier's site, so only a weak signal.
        severity, score = "low", 20
    owner = hostname if _is_ip_address(hostname) else registered_domain(hostname)
    return Finding(
        id="brand_impersonation",
        title=f"Possible {hit.brand.name} impersonation",
        description=(
            seen.format(brand=hit.brand.name, seen=hit.seen)
            + f" The site you would actually visit is '{owner}'. "
            "Open the company's site by typing its address yourself."
        ),
        severity=severity,
        score_impact=score,
    )


def suspicious_path_check(parsed, hostname: str, url: str) -> Optional[Finding]:
    """Flag sign-in and account words in the path, or stacked up in the domain."""
    if official_brand(hostname) and not parsed.username:
        return None  # a login page on the company's own site is normal
    in_path = [
        seg for seg in (parsed.path or "").lower().split("/") if seg in SUSPICIOUS_PATH_SEGMENTS
    ]
    in_host = [] if _is_ip_address(hostname) else sign_in_words(hostname)
    impersonation = _impersonation(parsed, hostname)
    # One such word in a domain is common (login.example.com). Several, or one
    # beside a borrowed company name, is not.
    if len(in_host) < 2 and not (impersonation and impersonation.kind != "path"):
        in_host = []

    score = 10 if in_path else 0
    if in_host:
        score += 35 if len(in_host) >= 3 else 20
    if not score:
        return None
    words = ", ".join(dict.fromkeys(in_host + in_path))
    return Finding(
        id="suspicious_path",
        title="Sign-in or account words in the address",
        description=(
            f"The address contains words often used to collect passwords: {words}. "
            "Real sites use them too, so this matters most alongside other warnings."
        ),
        severity="medium",
        score_impact=score,
    )


def punycode_check(parsed, hostname: str, url: str) -> Optional[Finding]:
    """Flag internationalized domain names encoded with Punycode."""
    if hostname and "xn--" in hostname.lower():
        return Finding(
            id="punycode",
            title="Punycode (internationalized) domain",
            description=(
                "The domain contains a Punycode label ('xn--'), indicating an "
                "internationalized domain name (IDN). IDNs can be used for "
                "homograph attacks that mimic legitimate domains."
            ),
            severity="medium",
            score_impact=12,
        )
    return None


def double_slash_redirect_check(parsed, hostname: str, url: str) -> Optional[Finding]:
    """Flag double slashes in the path, which may trigger open redirects."""
    path = parsed.path or ""
    if "//" in path:
        return Finding(
            id="double_slash_redirect",
            title="Double slash in URL path",
            description=(
                "The URL path contains '//', which in some server "
                "configurations can trigger an open redirect to a different "
                "domain."
            ),
            severity="low",
            score_impact=8,
        )
    return None


def port_check(parsed, hostname: str, url: str) -> Optional[Finding]:
    """Flag non-standard ports."""
    port = parsed.port
    if port is not None and port not in (80, 443):
        return Finding(
            id="nonstandard_port",
            title=f"Non-standard port (:{port})",
            description=(
                f"The URL specifies port {port}, which is not a standard web "
                "port (80/443). Phishing sites sometimes use unusual ports to "
                "evade basic filters."
            ),
            severity="low",
            score_impact=8,
        )
    return None


def data_uri_check(parsed, hostname: str, url: str) -> Optional[Finding]:
    """Flag data: URIs, which embed content directly and can deliver phishing pages."""
    if parsed.scheme == "data":
        return Finding(
            id="data_uri",
            title="Data URI detected",
            description=(
                "This is a data: URI that embeds content directly in the URL. "
                "Data URIs can deliver fully functional phishing pages without "
                "a server and bypass domain-based blocklists."
            ),
            severity="critical",
            score_impact=30,
        )
    return None


def excessive_dots_check(parsed, hostname: str, url: str) -> Optional[Finding]:
    """Flag domains with more than 4 dots."""
    if not hostname:
        return None
    dot_count = hostname.count(".")
    if dot_count > 4:
        return Finding(
            id="excessive_dots",
            title=f"Excessive dots in domain ({dot_count})",
            description=(
                "The hostname contains an unusually high number of dots, which "
                "can indicate an attempt to create a confusing, legitimate-looking "
                "domain structure."
            ),
            severity="medium",
            score_impact=10,
        )
    return None


# ---------------------------------------------------------------------------
# Rule registry
# ---------------------------------------------------------------------------

ALL_RULES = [
    scheme_check,
    ip_address_check,
    suspicious_tld_check,
    url_length_check,
    subdomain_depth_check,
    at_symbol_check,
    url_shortener_check,
    suspicious_chars_check,
    brand_impersonation_check,
    suspicious_path_check,
    punycode_check,
    double_slash_redirect_check,
    port_check,
    data_uri_check,
    excessive_dots_check,
]

# ---------------------------------------------------------------------------
# Disclaimer
# ---------------------------------------------------------------------------

DISCLAIMER = (
    "This analysis uses heuristic rules to estimate risk. It cannot definitively "
    "prove a URL is safe or malicious. Always exercise caution and verify URLs "
    "through official channels."
)


# ---------------------------------------------------------------------------
# Summary generation
# ---------------------------------------------------------------------------

def _build_summary(findings: list[Finding], risk_score: int, risk_level: str) -> str:
    """Build a human-readable summary of the analysis."""
    if not findings:
        return (
            "No suspicious indicators were detected. The URL appears "
            "structurally normal, but this does not guarantee it is safe."
        )

    high_sev = [f for f in findings if f.severity in ("high", "critical")]
    med_sev = [f for f in findings if f.severity == "medium"]

    parts: list[str] = [
        f"Risk score: {risk_score}/100 ({risk_level} risk). "
        f"{len(findings)} indicator(s) detected."
    ]

    if high_sev:
        titles = ", ".join(f.title for f in high_sev)
        parts.append(f"High-severity findings: {titles}.")

    if med_sev:
        titles = ", ".join(f.title for f in med_sev)
        parts.append(f"Medium-severity findings: {titles}.")

    return " ".join(parts)


# ---------------------------------------------------------------------------
# Main analysis entry point
# ---------------------------------------------------------------------------

def analyze_url(url: str) -> HeuristicResult:
    """Run all heuristic rules against *url* and return the aggregated result.

    The function only inspects the URL string – it never fetches or renders
    the target resource.
    """
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()

    findings: list[Finding] = []
    for rule_fn in ALL_RULES:
        finding = rule_fn(parsed, hostname, url)
        if finding is not None:
            findings.append(finding)

    raw_score = sum(f.score_impact for f in findings)
    risk_score = min(raw_score, 100)

    if risk_score <= 30:
        risk_level = "low"
    elif risk_score <= 60:
        risk_level = "medium"
    else:
        risk_level = "high"

    components = extract_url_components(url)
    summary = _build_summary(findings, risk_score, risk_level)

    return HeuristicResult(
        risk_score=risk_score,
        risk_level=risk_level,
        findings=findings,
        url_components=components,
        summary=summary,
        disclaimer=DISCLAIMER,
    )
