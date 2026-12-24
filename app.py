"""All-in-One Security Toolkit — multi-page Flask site.

A landing page plus a dedicated page per tool (description, how to use, what
to test, and the live panel). The five security modules back the /scan/*
endpoints that each tool page calls.

Run locally:  python app.py   ->  http://127.0.0.1:5000

For educational use. Only test systems, URLs, and hashes you own or are
explicitly authorized to test.
"""

from flask import Flask, render_template, request, jsonify, abort

from modules import (
    port_scanner,
    breach_checker,
    url_analyzer,
    header_scanner,
    hash_cracker,
)

app = Flask(__name__)


# ---------------------------------------------------------------------------
# Tool metadata — one source of truth. Drives the home page, the navigation,
# and each tool's own page.
# ---------------------------------------------------------------------------
TOOLS = {
    "ports": {
        "slug": "ports",
        "num": 1,
        "icon": "🔌",
        "name": "Port Scanner",
        "tagline": "See which TCP ports are open on a host.",
        "endpoint": "/scan/ports",
        "button": "Scan Ports",
        "what": (
            "Checks a list of common TCP ports on a target host and reports "
            "which ones are open (accepting connections)."
        ),
        "why": (
            "Every open port is a service exposed to the network and a "
            "potential entry point for an attacker. Knowing what is exposed is "
            "the first step in reducing your attack surface."
        ),
        "how": [
            "Enter a host to scan — use 127.0.0.1 for your own machine.",
            "Click \"Scan Ports\".",
            "Read the list of open ports and the service normally found on each.",
        ],
        "test": [
            "127.0.0.1 — your local machine (safe to scan).",
            "A port like 5432 showing open means a database is listening locally.",
        ],
        "note": "Only scan hosts you own or are authorized to test.",
        "fields": [
            {"name": "host", "label": "Target host", "type": "text",
             "placeholder": "127.0.0.1", "default": "127.0.0.1"},
        ],
    },
    "breach": {
        "slug": "breach",
        "num": 2,
        "icon": "🔑",
        "name": "Password Breach Checker",
        "tagline": "Check a password against known data breaches.",
        "endpoint": "/scan/breach",
        "button": "Check Password",
        "what": (
            "Tells you whether a password has appeared in known data breaches, "
            "using the Have I Been Pwned Pwned Passwords API."
        ),
        "why": (
            "If a password is already in a breach, attackers have it in their "
            "wordlists. Any account using it is one guess away from compromise."
        ),
        "how": [
            "Type a password to test.",
            "Click \"Check Password\".",
            "See whether it was found, and in how many breaches.",
        ],
        "test": [
            "password — appears in millions of breaches.",
            "A long random passphrase — should come back clean.",
        ],
        "note": (
            "Privacy by design (k-anonymity): the password is hashed locally "
            "and only the first 5 characters of that hash are sent. The "
            "password itself never leaves your machine."
        ),
        "fields": [
            {"name": "password", "label": "Password to test", "type": "password",
             "placeholder": "Enter a password", "default": ""},
        ],
    },
    "url": {
        "slug": "url",
        "num": 3,
        "icon": "🎣",
        "name": "Phishing URL Analyzer",
        "tagline": "Score how suspicious a URL looks.",
        "endpoint": "/scan/url",
        "button": "Analyze URL",
        "what": (
            "Scores a URL from 0–100 against common phishing red flags: no "
            "HTTPS, raw IP addresses, lookalike brand names, suspicious words, "
            "excessive length, and more."
        ),
        "why": (
            "Phishing links are a leading way accounts get stolen. A quick, "
            "explainable risk score helps a user pause before clicking."
        ),
        "how": [
            "Paste a URL to analyze.",
            "Click \"Analyze URL\".",
            "Read the risk score, the verdict, and the exact red flags found.",
        ],
        "test": [
            "http://paypal.com.secure-login.example/verify — high risk.",
            "https://github.com — low risk.",
        ],
        "note": "This is a heuristic checker, not a guarantee — use judgement too.",
        "fields": [
            {"name": "url", "label": "URL to analyze", "type": "text",
             "placeholder": "http://paypal.com.secure-login.example/verify",
             "default": ""},
        ],
    },
    "headers": {
        "slug": "headers",
        "num": 4,
        "icon": "🧱",
        "name": "HTTP Security-Header Scanner",
        "tagline": "Grade a website's security headers.",
        "endpoint": "/scan/headers",
        "button": "Scan Headers",
        "what": (
            "Fetches a website and checks whether it sets the most important "
            "security headers (HSTS, CSP, X-Frame-Options, and more), then "
            "grades the result from A to F."
        ),
        "why": (
            "Missing security headers are a common, easily fixable source of "
            "web vulnerabilities like clickjacking and cross-site scripting."
        ),
        "how": [
            "Enter a website URL.",
            "Click \"Scan Headers\".",
            "See the grade, which headers are present, and which are missing.",
        ],
        "test": [
            "https://github.com — strong headers, high grade.",
            "https://example.com — minimal headers, low grade.",
        ],
        "note": "Only scans publicly reachable sites over HTTPS.",
        "fields": [
            {"name": "url", "label": "Website URL", "type": "text",
             "placeholder": "https://github.com", "default": ""},
        ],
    },
    "hash": {
        "slug": "hash",
        "num": 5,
        "icon": "🧮",
        "name": "Hash Cracker",
        "tagline": "Show why weak passwords fall fast.",
        "endpoint": "/scan/hash",
        "button": "Crack Hash",
        "what": (
            "An educational demonstration: given the hash of a weak password "
            "and a small wordlist, it recovers the password almost instantly."
        ),
        "why": (
            "It proves, hands-on, why weak passwords and fast unsalted hashing "
            "are dangerous — and why real systems need long passwords and slow, "
            "salted hashing (bcrypt/argon2)."
        ),
        "how": [
            "Paste a hash and pick its algorithm (md5, sha1, sha256).",
            "Click \"Crack Hash\".",
            "If the password is in the wordlist, it is revealed with the count.",
        ],
        "test": [
            "md5 of 'password123' → 482c811da5d5b4bc6d497ffa98491e38, algo md5.",
            "A hash of a strong password — will not be found.",
        ],
        "note": "For your own test hashes in a classroom setting only.",
        "fields": [
            {"name": "hash", "label": "Hash to crack", "type": "text",
             "placeholder": "482c811da5d5b4bc6d497ffa98491e38", "default": ""},
            {"name": "algo", "label": "Algorithm", "type": "select",
             "options": ["md5", "sha1", "sha256"], "default": "md5"},
        ],
    },
}

# Ordered list for navigation and prev/next links.
TOOL_ORDER = ["ports", "breach", "url", "headers", "hash"]


@app.context_processor
def inject_nav():
    """Make the tool list available to every template (for the navbar)."""
    return {"nav_tools": [TOOLS[s] for s in TOOL_ORDER]}


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------
@app.route("/")
def home():
    return render_template("home.html", tools=[TOOLS[s] for s in TOOL_ORDER])


@app.route("/tool/<slug>")
def tool_page(slug):
    tool = TOOLS.get(slug)
    if not tool:
        abort(404)
    idx = TOOL_ORDER.index(slug)
    prev_tool = TOOLS[TOOL_ORDER[idx - 1]] if idx > 0 else None
    next_tool = TOOLS[TOOL_ORDER[idx + 1]] if idx < len(TOOL_ORDER) - 1 else None
    return render_template("tool.html", tool=tool, prev_tool=prev_tool, next_tool=next_tool)


@app.route("/about")
def about():
    return render_template("about.html", tools=[TOOLS[s] for s in TOOL_ORDER])


@app.errorhandler(404)
def not_found(_):
    return render_template("404.html"), 404


# ---------------------------------------------------------------------------
# API endpoints (called by each tool page via fetch)
# ---------------------------------------------------------------------------
@app.route("/scan/ports", methods=["POST"])
def scan_ports():
    host = (request.form.get("host") or "127.0.0.1").strip()
    return jsonify(port_scanner.scan(host))


@app.route("/scan/breach", methods=["POST"])
def scan_breach():
    password = request.form.get("password") or ""
    return jsonify(breach_checker.check(password))


@app.route("/scan/url", methods=["POST"])
def scan_url():
    url = (request.form.get("url") or "").strip()
    return jsonify(url_analyzer.analyze(url))


@app.route("/scan/headers", methods=["POST"])
def scan_headers():
    url = (request.form.get("url") or "").strip()
    return jsonify(header_scanner.scan(url))


@app.route("/scan/hash", methods=["POST"])
def scan_hash():
    target = (request.form.get("hash") or "").strip()
    algo = (request.form.get("algo") or "md5").strip()
    try:
        with open("wordlist.txt", "r", encoding="utf-8") as fh:
            words = fh.readlines()
    except FileNotFoundError:
        return jsonify({"error": "wordlist.txt not found."})
    return jsonify(hash_cracker.crack(target, words, algo))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
