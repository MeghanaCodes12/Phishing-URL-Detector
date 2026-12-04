import pytest
from app import analyze_url, is_trusted, find_lookalike

# (url, expected verdict)
VERDICT_CASES = [
    # Should be Safe
    ("https://www.google.com", "Safe"),
    ("https://github.com/login", "Safe"),
    ("https://www.paypal.com/signin", "Safe"),
    ("https://www.wikipedia.org/wiki/Phishing", "Safe"),
    ("http://example.com", "Safe"),
    ("google.com", "Safe"),
    ("https://bit.ly/abc123", "Safe"),
    ("https://www.example.com/this/is/a/very/long/path/that/keeps/going/and/going/forever/page.html", "Safe"),

    # Should be Suspicious
    ("http://192.168.1.5/login", "Suspicious"),
    ("http://paypa1.com", "Suspicious"),
    ("https://g00gle.com", "Suspicious"),
    ("https://gooogle.com", "Suspicious"),
    ("http://google.com@evil.tk/login", "Suspicious"),
    ("http://amaz0n-security-update.tk/", "Suspicious"),

    # Should be Likely Phishing
    ("http://login.paypal.com.evil.xyz/update", "Likely Phishing"),
    ("http://secure-paypal-login.xyz/verify", "Likely Phishing"),
    ("http://user@evil.com/login/verify/update", "Likely Phishing"),
    ("http://paypal-secure-account-verify.top/signin", "Likely Phishing"),
    ("http://192.168.1.5@evil.tk/login/verify/account", "Likely Phishing"),
    ("http://faceb00k.com/login", "Likely Phishing"),
]

# (url, exact expected score)
SCORE_CASES = [
    ("https://www.google.com", 0),
    ("http://example.com", 15),
    ("https://bit.ly/abc123", 10),
    ("http://192.168.1.5/login", 50),
    ("http://paypa1.com", 50),
    ("https://g00gle.com", 35),
    ("http://google.com@evil.tk/login", 55),
    ("http://secure-paypal-login.xyz/verify", 65),
    ("http://user@evil.com/login/verify/update", 65),
    ("http://login.paypal.com.evil.xyz/update", 70),
    ("http://192.168.1.5@evil.tk/login/verify/account", 75),
]


@pytest.mark.parametrize("url, expected", VERDICT_CASES)
def test_verdict(url, expected):
    score, verdict, level, reasons = analyze_url(url)
    assert verdict == expected


@pytest.mark.parametrize("url, expected_score", SCORE_CASES)
def test_exact_score(url, expected_score):
    score, verdict, level, reasons = analyze_url(url)
    assert score == expected_score


def test_score_never_exceeds_100():
    score, *_ = analyze_url(
        "http://192.168.1.5@login.secure.paypal.com.evil-account-verify.tk/login/verify/update/confirm"
    )
    assert score <= 100


# ---------- Helper functions ----------

def test_trusted_domains():
    assert is_trusted("github.com")
    assert is_trusted("gist.github.com")


def test_trusted_cannot_be_faked():
    assert not is_trusted("login.paypal.com.evil.xyz")
    assert not is_trusted("notgithub.com")


def test_lookalikes_found():
    assert find_lookalike("paypa1.com") == "paypal"
    assert find_lookalike("g00gle.com") == "google"


def test_normal_domain_is_not_lookalike():
    assert find_lookalike("example.com") is None
    
from app import app

def test_pages_load():
    client = app.test_client()
    assert client.get("/").status_code == 200
    assert client.get("/detector").status_code == 200

def test_scan_returns_result_page():
    client = app.test_client()
    response = client.post("/detector", data={"url": "http://paypa1.com"})
    assert response.status_code == 200
    assert b"Risk score" in response.data