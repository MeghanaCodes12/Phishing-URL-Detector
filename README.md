# URL Detector: Phishing URL Detection System

A beginner-friendly web app that checks a URL for common phishing signs and gives it a risk score from 0 to 100, with the reasons behind the score.

Built with **Python, Flask, HTML, and CSS**. It never visits the URL. It only analyzes the text of the link, so it is safe to test with suspicious links.

## Screenshots

| Opening page | Safe | Suspicious | Likely phishing |
|---|---|---|---|
| ![Landing](screenshots/landing.png) | ![Safe](screenshots/safe.png) | ![Suspicious](screenshots/suspicious.png) | ![Phishing](screenshots/phishing.png) |

## Features

- Animated opening page with a pop-out title
- Enter any URL and get an instant risk score and verdict
- Clear list of reasons for each score
- Risk meter bar on every result
- Trusted-domain list to reduce false alarms on well-known sites
- Lookalike detection (for example `paypa1.com` or `g00gle.com`)
- Recent scans list (last 5 checks) on the detector page
- Lavender theme, with mint (safe), peach (suspicious), and red (phishing) result cards and emoji faces
- Automated test suite with 36 tests

## How scoring works

Each failed check adds points. The total is capped at 100.

| Check | Points |
|---|---|
| No HTTPS | +15 |
| IP address instead of a domain name | +25 |
| `@` symbol in the URL | +20 |
| URL longer than 75 characters | +10 |
| Suspicious keywords (login, verify, secure...) | +10 each, max 30 (skipped for trusted domains) |
| Four or more dots in the domain (many subdomains) | +15 |
| Two or more hyphens in the domain | +10 |
| Suspicious top-level domain (.xyz, .tk, .top...) | +10 |
| URL shortener (bit.ly, tinyurl.com...) | +10 |
| Lookalike of a popular brand | +35 |

**Verdicts:** 0-29 Safe, 30-59 Suspicious, 60-100 Likely Phishing.

**Trusted domains:** a domain on the trusted list (such as `github.com`) skips the keyword check. The match is exact, so `login.paypal.com.evil.xyz` is not trusted, because its real domain is `evil.xyz`.

## Project structure

```
Phishing URL Detection/
├── app.py               # Flask routes and detection logic
├── test_detector.py     # Automated tests (pytest)
├── requirements.txt     # Dependencies (Flask)
├── README.md
├── .gitignore
├── templates/
│   ├── landing.html     # Opening page
│   ├── index.html       # URL input page + recent scans
│   └── result.html      # Score, verdict, and reasons
├── static/
│   ├── landing.css      # Opening page styles
│   └── style.css        # Detector and result styles
└── screenshots/
```

## How to run

```
git clone <your-repo-url>
cd "Phishing URL Detection"
python -m venv venv
venv\Scripts\activate        # Mac/Linux: source venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Then open http://127.0.0.1:5000 in your browser.

## Example URLs to try

| URL | Expected result |
|---|---|
| `https://www.google.com` | Safe (0) |
| `https://github.com/login` | Safe (trusted domain) |
| `http://192.168.1.5/login` | Suspicious (50) |
| `http://paypa1.com` | Suspicious (50, lookalike) |
| `http://login.paypal.com.evil.xyz/update` | Likely phishing (70) |
| `http://192.168.1.5@evil.tk/login/verify/account` | Likely phishing (75) |

## Running the tests

```
python -m pip install pytest
python -m pytest -v
```

The suite has 36 tests: 20 verdict cases (safe, suspicious, and phishing URLs), 11 exact-score checks, and 5 checks for the score cap and the trusted-domain and lookalike helpers.

These are regression tests on hand-picked URLs. They show that the rules behave as designed, but they are **not** a measure of real-world accuracy.

## Limitations

This is a rule-based learning project, not a replacement for real security tools.

- It can produce **false positives** (a legitimate site with a long URL or the word "login") and **false negatives** (a clever phishing site with a clean-looking URL, such as `https://evil-site.com`, scores 0).
- It only reads the URL text. It does not check domain age, page content, SSL certificates, or threat databases.
- A URL typed without `http://` or `https://` is treated as HTTP, so it gets the "no HTTPS" points.
- Domains such as `example.co.uk` are not parsed perfectly, because the tool does not use the public suffix list.
- The trusted-domain and brand lists are short and hand-written.
- Recent scans are kept in memory. They reset when the server restarts and are shared by everyone using the app.

## Future improvements

- Input validation with friendly error messages
- Domain age lookup (WHOIS)
- Check against Google Safe Browsing or PhishTank
- Scan history stored per user in SQLite
- Public-suffix-aware parsing with `tldextract`
- Evaluate accuracy on a public phishing dataset
- Deploy a live demo

## Disclaimer

For educational purposes only.