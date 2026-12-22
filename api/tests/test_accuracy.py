"""
Accuracy tests: real sites must stay low risk, and obvious fakes must be high risk.

The fake addresses are made-up examples of common tricks. Nothing is ever fetched.
"""

from __future__ import annotations

import pytest

from api.analyzer import _registered_domain, analyze_url


def ids(url: str) -> set[str]:
    return {f.id for f in analyze_url(url).findings}


# Real sign-in pages: no warnings at all.
REAL_SIGN_IN = [
    "https://www.maybank2u.com.my/home/m2u/common/login.do",
    "https://www.bankislam.com.my/",
    "https://www.cimbclicks.com.my/clicks/#/login",
    "https://mytax.hasil.gov.my/login",
    "https://accounts.google.com/signin",
    "https://login.microsoftonline.com/common/oauth2/authorize",
    "https://www.linkedin.com/login",
    "https://www.paypal.com/signin",
    "https://appleid.apple.com/account",
    "https://www.google.com.my/",
    "https://www.amazon.co.uk/ap/signin",
    "https://ambank.amonline.com.my/web/",
]


@pytest.mark.parametrize("url", REAL_SIGN_IN)
def test_real_sign_in_pages_are_clean(url):
    assert ids(url) == set()


# Ordinary pages that contain brand names or everyday words.
ORDINARY = [
    "https://github.com/google/guava",
    "https://en.wikipedia.org/wiki/Apple_Inc.",
    "https://www.bbc.co.uk/news/technology",
    "https://www.pineapple.com/recipes",
    "https://medium.com/@someone/my-post",
    "https://ru.wikipedia.org/wiki/%D0%A4%D0%B8%D1%88%D0%B8%D0%BD%D0%B3",
    "https://www.unikl.edu.my/",
    "https://bank.example.com/",
    "https://updates.example.com/latest",
    "https://goggles.com/",
    "https://www.bbc.co.uk/news/facebook-login-outage",
    "https://www.paypal.com.my/",
    "https://www.netflix.my/",
]


@pytest.mark.parametrize("url", ORDINARY)
def test_ordinary_pages_are_clean(url):
    assert ids(url) == set()


@pytest.mark.parametrize("url", ["https://github.com/login", "https://login.example.com/signin"])
def test_sign_in_page_on_an_unlisted_site_stays_low(url):
    assert analyze_url(url).risk_level == "low"


FAKES = [
    "http://maybank2u-secure-login.xyz/verify",
    "https://maybank2u.com.my.account-check.net/",
    "https://paypal-verify.com/login",
    "https://www.paypal-login.tk",
    "https://paypal.com.account-verification-service.tk/",
    "https://paypa1.com/signin",
    "https://g00gle.com/login",
    "https://micros0ft-support.com/verify",
    "https://gooogle.com/account/login",
    "https://support.apple.com.attacker.com/",
    "https://secure-cimbclicks.com.my/login",
    "https://maybank2u-login.vercel.app/signin",
    "https://www.paypal.com@evil.com/login",
    "http://45.12.9.8/maybank2u/login",
    "http://google.login.evil-site.tk/verify",
    "https://xn--80ak6aa92e.com/login",
    "https://lnstagram.com/accounts/login",
    "https://maybank-online-update.com/",
    "https://secure-hsbc-login.com/verify",
]


@pytest.mark.parametrize("url", FAKES)
def test_obvious_fakes_are_high_risk(url):
    result = analyze_url(url)
    assert result.risk_level == "high", (result.risk_score, [f.id for f in result.findings])


@pytest.mark.parametrize("url", ["https://paypa1.com/", "https://maybank2u-kl.com/", "https://facebok.com/login", "https://cimb.xyz/", "https://paypal.tk/"])
def test_lookalike_names_are_flagged(url):
    assert "brand_impersonation" in ids(url)


def test_several_sign_in_words_in_a_domain_raise_risk():
    assert analyze_url("https://secure-login-verify-account.com/").risk_level == "medium"


def test_user_pages_on_google_are_not_treated_as_google():
    assert ids("https://sites.google.com/view/maybank2u-login") == {"brand_impersonation"}


def test_warning_names_the_real_owner():
    finding = next(
        f for f in analyze_url("https://maybank2u.com.my.account-check.net/").findings if f.id == "brand_impersonation"
    )
    assert "account-check.net" in finding.description
    assert "Maybank" in finding.description


@pytest.mark.parametrize(
    "host, expected",
    [
        ("www.maybank2u.com.my", "maybank2u.com.my"),
        ("sub.example.co.uk", "example.co.uk"),
        ("a.b.example.com", "example.com"),
        ("someone.vercel.app", "someone.vercel.app"),
        ("example.com.", "example.com"),
        ("com.my", "com.my"),
        ("localhost", "localhost"),
    ],
)
def test_registered_domain(host, expected):
    assert _registered_domain(host) == expected
