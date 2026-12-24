"""Password Breach Checker module.

Checks whether a password has appeared in known data breaches using the
Have I Been Pwned "Pwned Passwords" range API with k-anonymity.

k-anonymity: we SHA-1 the password locally, then send only the first 5
characters of the hash to the API. The API returns every breached hash that
starts with those 5 characters. We match the rest of the hash locally. The
full password and full hash never leave your machine.
"""

import hashlib
import ssl
import urllib.request

try:
    import certifi
    _SSL_CONTEXT = ssl.create_default_context(cafile=certifi.where())
except ImportError:
    # Fall back to the system default if certifi isn't installed.
    _SSL_CONTEXT = ssl.create_default_context()

API = "https://api.pwnedpasswords.com/range/"


def check(password, timeout=10):
    """Return whether the password appears in breaches, and how many times."""
    if not password:
        return {"error": "No password provided."}

    # 1. Hash the password locally with SHA-1 (uppercase hex).
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    # 2. Send only the 5-char prefix to the API.
    try:
        req = urllib.request.Request(
            API + prefix, headers={"User-Agent": "security-toolkit-educational"}
        )
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CONTEXT) as resp:
            body = resp.read().decode("utf-8")
    except Exception as exc:  # network error, blocked host, etc.
        return {"error": f"Could not reach the breach API: {exc}"}

    # 3. Match the rest of the hash locally against the returned list.
    count = 0
    for line in body.splitlines():
        returned_suffix, _, times = line.partition(":")
        if returned_suffix.strip() == suffix:
            count = int(times.strip())
            break

    breached = count > 0
    return {
        "breached": breached,
        "count": count,
        "explanation": (
            f"This password has appeared in {count:,} known breaches — stop using it."
            if breached
            else "This password was not found in the breach dataset."
        ) + " Only the first 5 characters of its hash were sent; the password itself never left this machine.",
    }


if __name__ == "__main__":
    import json
    # "password" is famously breached — safe to use as a demo value.
    print(json.dumps(check("password"), indent=2))
