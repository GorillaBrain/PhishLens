"""
Who owns a web address, and is it pretending to be someone else?

Works from the address alone: no network lookups. The lists are deliberately
short, so an unlisted site is "unknown", never "safe".
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote


@dataclass(frozen=True)
class Brand:
    name: str
    words: tuple[str, ...]
    domains: frozenset[str]
    # Also an everyday word, so it only counts next to sign-in words.
    common_word: bool = False


def _brand(name: str, words: str, domains: str, common_word: bool = False) -> Brand:
    return Brand(name, tuple(words.split()), frozenset(domains.split()), common_word)


BRANDS: tuple[Brand, ...] = (
    _brand("Google", "google gmail youtube", "google.com gmail.com youtube.com googleapis.com withgoogle.com google.github.io"),
    _brand("Apple", "apple icloud appleid", "apple.com icloud.com apple.github.io", common_word=True),
    _brand(
        "Microsoft",
        "microsoft office365 microsoftonline",
        "microsoft.com microsoftonline.com live.com outlook.com office.com office365.com microsoft365.com "
        "azure.com windows.com microsoft.github.io",
    ),
    _brand("Amazon", "amazon", "amazon.com amazonaws.com", common_word=True),
    _brand("PayPal", "paypal", "paypal.com paypal.me paypalobjects.com"),
    _brand("Netflix", "netflix", "netflix.com"),
    _brand("Facebook", "facebook", "facebook.com fb.com"),
    _brand("Instagram", "instagram", "instagram.com"),
    _brand("WhatsApp", "whatsapp", "whatsapp.com"),
    _brand("X (Twitter)", "twitter", "twitter.com x.com"),
    _brand("LinkedIn", "linkedin", "linkedin.com"),
    _brand("Dropbox", "dropbox", "dropbox.com"),
    _brand("DHL", "dhl", "dhl.com"),
    _brand("HSBC", "hsbc", "hsbc.com hsbc.com.my hsbc.co.uk"),
    # Malaysia
    _brand("Maybank", "maybank2u maybank", "maybank2u.com.my maybank.com maybank.com.my"),
    _brand("CIMB", "cimbclicks cimbbank cimb", "cimb.com cimb.com.my cimbclicks.com.my cimbbank.com.my"),
    _brand("Public Bank", "publicbank pbebank", "publicbank.com.my pbebank.com publicbankgroup.com"),
    _brand("RHB", "rhb rhbgroup", "rhbgroup.com rhb.com.my"),
    _brand("Hong Leong Bank", "hongleong hongleongconnect", "hlb.com.my hongleongconnect.my"),
    _brand("AmBank", "ambank ambankonline", "ambank.com.my ambankgroup.com ambankonline.com amonline.com.my"),
    _brand("Bank Islam", "bankislam", "bankislam.com.my bankislam.com"),
    _brand("Bank Rakyat", "bankrakyat", "bankrakyat.com.my"),
    _brand("Shopee", "shopee", "shopee.com shopee.com.my"),
    _brand("Lazada", "lazada", "lazada.com lazada.com.my"),
    _brand("Touch 'n Go", "touchngo tngdigital", "touchngo.com.my tngdigital.com.my"),
    _brand("Pos Malaysia", "poslaju", "pos.com.my poslaju.com.my"),
    _brand("KWSP (EPF)", "kwsp", "kwsp.gov.my"),
    _brand("LHDN", "lhdn", "hasil.gov.my"),
)

# These companies run their own site in most countries (google.com.my, amazon.co.uk).
_WORLDWIDE = {"google", "amazon"}

# Anyone can publish here, so the company's name on the address proves nothing.
_USER_CONTENT_HOSTS = {"sites.google.com", "docs.google.com", "forms.office.com", "storage.googleapis.com"}
_USER_CONTENT_SUFFIXES = (".s3.amazonaws.com",)

# Free hosting: each customer gets a subdomain, which is what we treat as "the site".
_SHARED_HOSTS = {
    "github.io", "gitlab.io", "vercel.app", "netlify.app", "pages.dev", "workers.dev", "web.app",
    "firebaseapp.com", "herokuapp.com", "onrender.com", "glitch.me", "repl.co", "weebly.com",
    "wixsite.com", "blogspot.com", "wordpress.com", "azurewebsites.net", "translate.goog",
}

# Second-level labels used by country registries: com.my, co.uk, gov.my, ac.jp ...
_COUNTRY_SECOND_LEVEL = {
    "com", "co", "net", "org", "gov", "go", "edu", "ac", "mil", "or", "ne", "gob", "gouv", "nom", "name", "sch", "ltd", "plc",
}

SUSPICIOUS_TLDS: set[str] = {
    ".tk", ".ml", ".ga", ".cf", ".gq",
    ".buzz", ".top", ".xyz", ".club", ".work",
    ".date", ".racing", ".win", ".bid", ".stream",
    ".download", ".loan", ".men", ".click", ".link",
    ".trade",
}

SIGN_IN_WORDS = {
    "login", "logon", "signin", "verify", "verification", "secure", "security", "account", "accounts",
    "update", "confirm", "bank", "banking", "password", "credential", "wallet", "support", "unlock",
    "suspended", "billing", "payment", "refund", "recover", "recovery", "withdrawal", "tac", "otp",
}
_AFFIXES = SIGN_IN_WORDS | {"my", "get", "www", "web", "online", "help", "service", "app", "team", "official", "id"}

_LOOKALIKE_LETTERS = str.maketrans(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0455\u0458\u0501\u04bb\u051b\u051d\u04cf\u043a\u043c\u0442\u0432\u043d"
    "\u03bf\u03b1\u03c1\u03bd\u03b9\u03ba",
    "aeopcyxisjdhqwlkmtbh" "oapvik",
)


def registered_domain(hostname: str) -> str:
    """The part of a hostname someone registered: ``www.maybank2u.com.my`` -> ``maybank2u.com.my``."""
    parts = hostname.rstrip(".").lower().split(".")
    last_two = ".".join(parts[-2:])
    size = 2
    if last_two in _SHARED_HOSTS or (len(parts[-1]) == 2 and len(parts) > 1 and parts[-2] in _COUNTRY_SECOND_LEVEL):
        size = 3
    return ".".join(parts[-size:])


def official_brand(hostname: str) -> Brand | None:
    """The company that really runs this host, if it's one we know."""
    host = hostname.rstrip(".").lower()
    if host in _USER_CONTENT_HOSTS or host.endswith(_USER_CONTENT_SUFFIXES):
        return None
    return _domain_owner(registered_domain(host))


def _domain_owner(domain: str) -> Brand | None:
    label, _, suffix = domain.partition(".")
    for brand in BRANDS:
        if domain in brand.domains:
            return brand
        country = suffix.split(".")[-1]
        if label in _WORLDWIDE and label in brand.words and len(country) == 2 and "." + country not in SUSPICIOUS_TLDS:
            return brand
    return None


def words_in(text: str) -> list[str]:
    return [w for w in re.split(r"[\W_]+", text.lower()) if w]


def sign_in_words(text: str) -> list[str]:
    return [w for w in words_in(text) if w in SIGN_IN_WORDS]


@dataclass(frozen=True)
class Impersonation:
    brand: Brand
    # "address": the full real address is inside a different site's address
    # "misspelled": paypa1, gooogle   "name": the name on someone else's domain
    # "subdomain": the name in front of someone else's domain   "path": after the slash
    kind: str
    seen: str


def _decode_label(label: str) -> str:
    if label.startswith("xn--"):
        try:
            return label[4:].encode("ascii").decode("punycode")
        except (UnicodeError, ValueError):
            return label
    return label


def _plain_spellings(word: str) -> set[str]:
    """What a disguised word reads as: ``paypa1`` -> ``paypal``."""
    base = unicodedata.normalize("NFKD", word.translate(_LOOKALIKE_LETTERS))
    base = "".join(c for c in base if not unicodedata.combining(c))
    out = {base}
    for one in "li":
        swapped = base.translate(str.maketrans("034578", "oeastb")).replace("1", one)
        out |= {swapped, swapped.replace("rn", "m"), swapped.replace("vv", "w")}
    out |= {base.replace("l", "i", 1), base.replace("i", "l", 1)}  # lnstagram, paypai
    return out


def _collapse(word: str) -> str:
    return re.sub(r"(.)\1+", r"\1", word)


def _one_typo_apart(a: str, b: str) -> bool:
    if abs(len(a) - len(b)) > 1 or a == b:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) == len(b):
        return a[i + 1 :] == b[i + 1 :] or (a[i : i + 2] == b[i : i + 2][::-1] and a[i + 2 :] == b[i + 2 :])
    long, short = (a, b) if len(a) > len(b) else (b, a)
    return long[i + 1 :] == short[i:]


def _contains(word: str, target: str) -> bool:
    """``paypal``, ``paypallogin`` and ``mypaypal`` contain "paypal"; ``pineapple`` doesn't contain "apple"."""
    if word == target:
        return True
    if len(target) < 5:
        return False
    for rest in (word.removeprefix(target), word.removesuffix(target)):
        if rest != word and (rest.isdigit() or rest in _AFFIXES):
            return True
    return False


def _match(word: str, has_sign_in_word: bool) -> tuple[Brand, bool] | None:
    """The brand a word refers to, and whether it's a disguised spelling."""
    for brand in BRANDS:
        if (has_sign_in_word or not brand.common_word) and any(_contains(word, w) for w in brand.words):
            return brand, False
    spellings = _plain_spellings(word)
    for brand in BRANDS:
        for w in brand.words:
            if any(s != word and _contains(s, w) for s in spellings):
                return brand, True
            if len(w) < 6:
                continue
            for s in spellings:
                if _collapse(s) == _collapse(w):
                    return brand, True
                if has_sign_in_word and s[:2] == w[:2] and s[-1:] == w[-1:] and _one_typo_apart(s, w):
                    return brand, True
    return None


def find_impersonation(hostname: str, path: str, username: str, is_ip: bool) -> Impersonation | None:
    """The strongest sign that this address borrows a known company's name, if any."""
    if not hostname or (official_brand(hostname) and not username):
        return None
    host = hostname.rstrip(".").lower()
    domain = host if is_ip else registered_domain(host)
    in_front = "" if is_ip else host[: -len(domain)].rstrip(".")
    owner = None if is_ip else _domain_owner(domain)

    # A complete real address placed before the real destination.
    for text in (unquote(username).lower(), in_front):
        labels = text.split(".")
        for i in range(len(labels) - 1):
            for j in range(i + 2, len(labels) + 1):
                candidate = ".".join(labels[i:j])
                brand = _domain_owner(candidate)
                if brand and brand is not owner:
                    return Impersonation(brand, "address", candidate)

    path_text = unquote(path)
    has_sign_in_word = bool(sign_in_words(host) or sign_in_words(path_text))
    if not is_ip and owner is None:
        for kind, text in (("name", domain.split(".")[0]), ("subdomain", in_front)):
            for label in filter(None, text.split(".")):
                for word in words_in(_decode_label(label)):
                    hit = _match(word, has_sign_in_word)
                    # "paypal.de" may well be PayPal: an exact name on an ordinary ending proves nothing.
                    ordinary = "." + domain.rsplit(".", 1)[-1] not in SUSPICIOUS_TLDS and not _on_shared_host(domain)
                    if hit and not hit[1] and kind == "name" and word == label and ordinary:
                        continue
                    if hit:
                        return Impersonation(hit[0], "misspelled" if hit[1] else kind, _decode_label(label))
    if sign_in_words(path_text):
        # A segment made only of the name and sign-in words. "facebook-login-outage" is a news story.
        for word in words_in(path_text):
            hit = _match(word, True)
            segments = [words_in(seg) for seg in path_text.split("/")]
            if not any(word in seg and all(w == word or w in _AFFIXES for w in seg) for seg in segments):
                continue
            if hit and hit[0] is not owner and not hit[1]:
                return Impersonation(hit[0], "path", word)
    return None


def _on_shared_host(domain: str) -> bool:
    return ".".join(domain.split(".")[-2:]) in _SHARED_HOSTS
