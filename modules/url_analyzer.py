"""Phishing URL Analyzer module.

Scores how suspicious a URL looks using simple, explainable heuristics.
This is a lightweight red-flag checker, not a guarantee — it helps a user
pause before clicking. Each flag adds to a risk score.
"""

import re
from urllib.parse import urlparse

# Words often abused in phishing links to look trustworthy.
SUSPICIOUS_WORDS = [
    "login", "verify", "secure", "account", "update", "bank",
    "confirm", "password", "signin", "wallet", "free", "bonus",
]

# Brands commonly impersonated (used to spot lookalike domains).
COMMON_BRANDS = ["paypal", "apple", "amazon", "microsoft", "google", "netflix"]

IP_PATTERN = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def analyze(url):
    """Return a risk score (0-100), the flags found, and a verdict."""
    if not url:
        return {"error": "No URL provided."}

    if "://" not in url:
        url = "http://" + url  # let urlparse read it

    parsed = urlparse(url)
    host = parsed.hostname or ""
    flags = []
    score = 0

    # No HTTPS.
    if parsed.scheme != "https":
        flags.append("Does not use HTTPS")
        score += 20

    # Raw IP address instead of a domain name.
    if IP_PATTERN.match(host):
        flags.append("Uses a raw IP address as the domain")
        score += 25

    # Suspicious words in the URL.
    low = url.lower()
    hits = [w for w in SUSPICIOUS_WORDS if w in low]
    if hits:
        flags.append("Contains suspicious words: " + ", ".join(hits))
        score += min(10 * len(hits), 25)

    # Lookalike brand: a known brand appears but not as the real registered domain.
    for brand in COMMON_BRANDS:
        if brand in low and not host.endswith(brand + ".com"):
            flags.append(f"Mentions '{brand}' but the domain is not {brand}.com")
            score += 20
            break

    # Very long URL.
    if len(url) > 75:
        flags.append("URL is unusually long")
        score += 10

    # Lots of subdomains (e.g. paypal.com.secure-login.example).
    if host.count(".") >= 4:
        flags.append("Has an unusually deep subdomain chain")
        score += 15

    # "@" in the URL can hide the real destination.
    if "@" in url:
        flags.append("Contains '@', which can mask the real destination")
        score += 20

    score = min(score, 100)
    if score >= 60:
        verdict = "High risk — likely phishing"
    elif score >= 30:
        verdict = "Suspicious — be careful"
    else:
        verdict = "Looks low risk"

    return {
        "url": url,
        "risk_score": score,
        "flags": flags or ["No obvious red flags found"],
        "verdict": verdict,
        "explanation": f"Risk score {score}/100 based on {len(flags)} red flag(s).",
    }


if __name__ == "__main__":
    import json
    print(json.dumps(analyze("http://paypal.com.secure-login.example/verify"), indent=2))
