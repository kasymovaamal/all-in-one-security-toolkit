"""HTTP Security-Header Scanner module.

Fetches a website and checks whether it sets the most important security
headers, then grades the result. Missing headers are a common, easily
fixable source of web vulnerabilities.
"""

import ssl
import urllib.request

try:
    import certifi
    _SSL_CONTEXT = ssl.create_default_context(cafile=certifi.where())
except ImportError:
    _SSL_CONTEXT = ssl.create_default_context()

# Header -> what it protects against, in plain language.
IMPORTANT_HEADERS = {
    "Strict-Transport-Security": "Forces browsers to use HTTPS (stops downgrade attacks)",
    "Content-Security-Policy": "Limits what scripts can run (reduces XSS)",
    "X-Frame-Options": "Stops the page being framed (clickjacking)",
    "X-Content-Type-Options": "Stops MIME-type sniffing",
    "Referrer-Policy": "Controls how much referrer info is leaked",
    "Permissions-Policy": "Restricts access to camera, mic, geolocation, etc.",
}


def scan(url, timeout=10):
    """Fetch the URL and grade its security headers."""
    if not url:
        return {"error": "No URL provided."}
    if "://" not in url:
        url = "https://" + url

    try:
        req = urllib.request.Request(
            url, headers={"User-Agent": "security-toolkit-educational"}
        )
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CONTEXT) as resp:
            headers = {k.title(): v for k, v in resp.getheaders()}
    except Exception as exc:
        return {"error": f"Could not fetch the site: {exc}"}

    present, missing = [], []
    for header, purpose in IMPORTANT_HEADERS.items():
        if header in headers:
            present.append({"header": header, "purpose": purpose})
        else:
            missing.append({"header": header, "purpose": purpose})

    total = len(IMPORTANT_HEADERS)
    found = len(present)
    pct = round(found / total * 100)
    grade = (
        "A" if pct >= 90 else
        "B" if pct >= 70 else
        "C" if pct >= 50 else
        "D" if pct >= 30 else "F"
    )

    return {
        "url": url,
        "grade": grade,
        "score": f"{found}/{total}",
        "present": present,
        "missing": missing,
        "explanation": (
            f"Grade {grade}: {found} of {total} key security headers are set. "
            "Each missing header leaves a specific, well-known weakness open."
        ),
    }


if __name__ == "__main__":
    import json
    print(json.dumps(scan("https://example.com"), indent=2))
