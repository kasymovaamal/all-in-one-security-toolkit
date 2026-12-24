# 🛡️ All-in-One Security Toolkit

A single web dashboard that brings together five common security checks that
an analyst would otherwise run as separate tools. Built with Python + Flask,
it runs locally in your browser — no server, no cost.

> **For educational use only.** Only scan hosts, URLs, passwords, and hashes
> that you own or are explicitly authorized to test.

## Modules

| # | Module | What it does | Why it matters |
|---|--------|--------------|----------------|
| 1 | **Port Scanner** | Checks which common TCP ports are open on a host | Open ports are entry points for attackers |
| 2 | **Password Breach Checker** | Checks a password against Have I Been Pwned using k-anonymity | Shows if a password is already compromised |
| 3 | **Phishing URL Analyzer** | Scores a URL against common phishing red flags | Helps users avoid phishing links |
| 4 | **HTTP Security-Header Scanner** | Fetches a site and grades its security headers | Missing headers = common web weaknesses |
| 5 | **Hash Cracker (demo)** | Tries a small wordlist against a weak hash | Proves why weak passwords are dangerous |

## Architecture

```
Browser dashboard  →  Flask backend  →  security module  →  result back to page
```

- **Backend:** Python + Flask. Each module is an independent, testable function in `modules/`.
- **Frontend:** a multi-page site — a landing page, a dedicated page per tool, and an About page — sharing one layout (`base.html`). Each tool page POSTs its inputs to a `/scan/*` endpoint and shows the JSON result.
- **Runs locally** at `http://127.0.0.1:5000`.

## Pages

| Route | Page |
|-------|------|
| `/` | Home — hero, tool cards, how-it-works |
| `/tool/ports` | Port Scanner (description + live panel) |
| `/tool/breach` | Password Breach Checker |
| `/tool/url` | Phishing URL Analyzer |
| `/tool/headers` | HTTP Security-Header Scanner |
| `/tool/hash` | Hash Cracker |
| `/about` | About the project |

## Project structure

```
security-toolkit/
├── app.py                  # Flask server, tool metadata + routes
├── requirements.txt
├── wordlist.txt            # small demo wordlist for the hash cracker
├── modules/
│   ├── port_scanner.py
│   ├── breach_checker.py
│   ├── url_analyzer.py
│   ├── header_scanner.py
│   └── hash_cracker.py
├── templates/
│   ├── base.html           # shared layout (navbar + footer)
│   ├── home.html           # landing page
│   ├── tool.html           # one template drives every tool page
│   ├── about.html
│   └── 404.html
└── static/
    ├── style.css
    └── app.js              # fetch + render results
```

## Setup & run

```bash
# 1. clone
git clone <your-repo-url>
cd security-toolkit

# 2. create a virtual environment
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# 3. install dependencies
pip install -r requirements.txt

# 4. run
python app.py
```

Then open **http://127.0.0.1:5000** in your browser.

## Try each module

Each module can also run on its own from the command line (handy for testing):

```bash
python modules/port_scanner.py
python modules/breach_checker.py     # needs internet
python modules/url_analyzer.py
python modules/header_scanner.py     # needs internet
python modules/hash_cracker.py
```

Demo inputs for the dashboard:

- **Port Scanner:** `127.0.0.1`
- **Breach Checker:** `password` (famously breached)
- **URL Analyzer:** `http://paypal.com.secure-login.example/verify` vs `https://github.com`
- **Header Scanner:** `https://example.com`
- **Hash Cracker:** md5 of `password123` → `482c811da5d5b4bc6d497ffa98491e38`, algo `md5`

## Possible extensions

- Machine-learning phishing classifier instead of heuristics
- A database to save scan history
- Export results as a PDF report
