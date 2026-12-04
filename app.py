from flask import Flask, render_template, request
from urllib.parse import urlparse
from difflib import SequenceMatcher
from collections import deque
import re

app = Flask(__name__)

# Words often used in phishing URLs
SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "update", "bank",
    "account", "paypal", "password", "confirm", "signin"
]

# Top-level domains often abused in phishing
SUSPICIOUS_TLDS = [".xyz", ".tk", ".top", ".click", ".ml", ".ga", ".cf", ".gq", ".work", ".zip"]

# URL shortening services (they hide the real destination)
SHORTENERS = ["bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "rebrand.ly"]

# Well-known sites: keyword checks are skipped for these
TRUSTED_DOMAINS = [
    "google.com", "github.com", "microsoft.com", "apple.com", "amazon.com",
    "facebook.com", "paypal.com", "netflix.com", "linkedin.com",
    "instagram.com", "wikipedia.org", "youtube.com"
]

# Brand names that attackers like to imitate
BRANDS = [
    "google", "paypal", "facebook", "amazon", "microsoft",
    "apple", "netflix", "instagram", "github", "linkedin", "youtube"
]

# Look-alike characters attackers swap in (paypa1 -> paypal)
LOOKALIKE_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a"})

# Remembers the last 5 scans (newest first); resets when the server restarts
history = deque(maxlen=5)


def is_trusted(domain):
    """True if the domain is, or is a subdomain of, a trusted domain."""
    return any(domain == t or domain.endswith("." + t) for t in TRUSTED_DOMAINS)


def find_lookalike(domain):
    """Return the brand this domain imitates, or None."""
    parts = domain.split(".")
    if len(parts) < 2:
        return None
    name = parts[-2]                      # 'paypa1' from 'www.paypa1.com'
    cleaned = name.translate(LOOKALIKE_MAP)
    for brand in BRANDS:
        if name == brand:
            continue                      # exact name (not on trusted list): not a lookalike
        if cleaned == brand:
            return brand
        if SequenceMatcher(None, name, brand).ratio() >= 0.85:
            return brand
    return None


def analyze_url(url):
    score = 0
    reasons = []

    # Add "http://" if the user typed a URL without a scheme
    if "://" not in url:
        url = "http://" + url

    parsed = urlparse(url)
    host = parsed.netloc.lower()

    # Plain domain: remove anything before '@' and the port
    domain = host.split("@")[-1].split(":")[0]
    trusted = is_trusted(domain)

    # Check 1: HTTPS
    if parsed.scheme != "https":
        score += 15
        reasons.append("Does not use HTTPS (connection is not encrypted)")

    # Check 2: IP address instead of a domain name
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}(:\d+)?", host):
        score += 25
        reasons.append("Uses an IP address instead of a domain name")

    # Check 3: '@' symbol (can hide the real destination)
    if "@" in url:
        score += 20
        reasons.append("Contains an '@' symbol, which can hide the real website")

    # Check 4: very long URL
    if len(url) > 75:
        score += 10
        reasons.append("URL is unusually long")

    # Check 5: suspicious keywords (max 30 points), skipped for trusted domains
    found = [word for word in SUSPICIOUS_KEYWORDS if word in url.lower()]
    if found and not trusted:
        score += min(len(found) * 10, 30)
        reasons.append("Contains suspicious keywords: " + ", ".join(found))
    elif found and trusted:
        reasons.append("Keywords ignored because the domain is on the trusted list")

    # Check 6: too many subdomains
    if domain.count(".") >= 4:
        score += 15
        reasons.append("Has many subdomains (a common trick to imitate real sites)")

    # Check 7: hyphens in the domain
    if domain.count("-") >= 2:
        score += 10
        reasons.append("Domain contains multiple hyphens")

    # Check 8: suspicious top-level domain
    if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 10
        reasons.append("Uses a top-level domain often seen in phishing")

    # Check 9: URL shortener
    if domain in SHORTENERS:
        score += 10
        reasons.append("Uses a URL shortener, which hides the real destination")

    # Check 10: lookalike of a popular brand
    if not trusted:
        brand = find_lookalike(domain)
        if brand:
            score += 35
            reasons.append(f"Domain looks like a copy of '{brand}'")

    # Keep the score between 0 and 100
    score = min(score, 100)

    # Decide the verdict
    if score >= 60:
        verdict = "Likely Phishing"
        level = "danger"
    elif score >= 30:
        verdict = "Suspicious"
        level = "warning"
    else:
        verdict = "Safe"
        level = "safe"

    return score, verdict, level, reasons


@app.route("/")
def landing():
    return render_template("landing.html")


@app.route("/detector", methods=["GET", "POST"])
def detector():
    if request.method == "POST":
        url = request.form["url"].strip()
        score, verdict, level, reasons = analyze_url(url)

        # Save this scan at the front of the history
        history.appendleft({
            "url": url, "score": score,
            "verdict": verdict, "level": level
        })

        return render_template(
            "result.html",
            url=url, score=score, verdict=verdict,
            level=level, reasons=reasons
        )
    return render_template("index.html", history=history)


if __name__ == "__main__":
    app.run(debug=True)