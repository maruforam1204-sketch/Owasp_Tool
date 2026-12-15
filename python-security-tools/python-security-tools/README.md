# OWASP Top 10 URL Vulnerability Scanner

A small, readable web scanner in plain Python. It crawls a website, checks it for
the most common OWASP Top 10 mistakes, and reports every finding with a severity
level and a fix tip — from the terminal or from a local web dashboard.

**Only uses `requests` (HTTP) + `beautifulsoup4` (reading HTML). Everything else
is the Python standard library.**

## Folder layout

```
owasp-scanner/
├── owasp_top10_scanner.py    # core scan engine + command-line scanner
├── scanner_web.py            # local web dashboard around the same engine
├── practice_target.py        # a fake vulnerable site to test against
├── requirements.txt
├── README.md
└── samples/
    └── report.json           # example output from a practice-target scan
```

## Setup

```bash
pip install -r requirements.txt
```

## What it does (one line)

It crawls a website and checks it for the most common OWASP Top 10 mistakes,
then prints a report with a severity level for each finding.

## How it works (4 steps)

1. **Crawl** – start at the given URL, read every `<a href>` link on the page,
   keep the ones on the same host, and repeat up to `--max-pages` pages.
2. **Test** – run a small function per check. Each function sends one HTTP
   request and looks for a specific sign of a bug.
3. **Record** – every problem is added to one list as
   `{title, severity, url, detail, fix}`.
4. **Report** – sort by severity, print to the console, save the same data as
   `report.json`.

## The checks (and what each one proves)

| Check | OWASP category | How it detects it | Severity |
|-------|----------------|-------------------|----------|
| Site on plain HTTP | A02 Cryptographic failures | URL scheme is `http://` | Medium |
| Missing security headers | A05 Security misconfiguration | `Content-Security-Policy`, `X-Frame-Options`, `HSTS`, `X-Content-Type-Options`, `Referrer-Policy` not in the response | Medium / Low / Info |
| Server version shown | A05 | `Server:` header contains a version number | Info |
| Sensitive files exposed | A02 / A05 | `/.env`, `/.git/HEAD`, `/backup.zip`, `/phpinfo.php` return HTTP 200 | High |
| Admin area open | A01 Broken access control | `/admin`, `/dashboard`, `/manage` return 200 instead of redirecting to a login | High |
| Cookie flags missing | A07 Auth failures | `Set-Cookie` without `HttpOnly` (and `Secure` on HTTPS) | Low |
| SQL injection | A03 Injection | add `'` to a parameter and look for a database error string in the page | High |
| Reflected XSS | A03 Injection | put `<script>alert(1)</script>` in a parameter and see if it comes back unencoded | High |
| Open redirect / SSRF | A10 SSRF | replace a `url`, `next`, `redirect`-style parameter with an outside URL and read the `Location` header | Medium / Low |
| Password form on HTTP | A07 Auth failures | `<input type="password">` on an HTTP page or form action | High |
| Login form without CSRF token | A07 | no hidden field whose name contains `csrf` / `token` | Low |

## Run the CLI

```bash
# 1. start the fake vulnerable site (in one terminal)
python practice_target.py

# 2. scan it (in another terminal)
python owasp_top10_scanner.py http://127.0.0.1:8000

# options
python owasp_top10_scanner.py http://127.0.0.1:8000 --max-pages 20 --json my-report.json
```

For a real site the tool first asks you to confirm you have permission
(`--yes` skips the question — only use it for targets you own).

## Web dashboard

`scanner_web.py` is a local website around the same `Scanner` class, so the
CLI and the dashboard always run identical checks. It needs **no extra
dependencies** — it uses the Python standard library (`http.server`).

```bash
# terminal 1 - the fake vulnerable site
python practice_target.py

# terminal 2 - the dashboard, then open http://127.0.0.1:5000
python scanner_web.py
```

What the dashboard gives you:

- a form to enter the target, page limit and timeout, with an authorization
  checkbox (enforced on the server for any non-local target),
- live crawl/scan progress while the checks run in a background thread,
- severity summary cards and a severity donut for each scan,
- OWASP category coverage for the current scan,
- a findings table with severity filters and text search; click a row to see
  the evidence and the fix,
- **Download JSON** and a **printable report** page (Ctrl+P → save as PDF),
- history of every scan in the session — click one to reopen its report.

Options: `--port 5000` to change the port, `--no-browser` to stop it opening
a tab. The server binds `127.0.0.1` only, so it is never exposed to a network.

Each scan job lives in memory, so restarting the server clears the history;
use the JSON download if you want to keep a report.

## Sample result

Real output from scanning the practice target (full JSON in
[`samples/report.json`](samples/report.json)):

```
High    Sensitive file exposed: /.env
High    Admin area reachable: /admin
High    Possible SQL Injection
High    Possible Reflected XSS
High    Password form on an HTTP page
Medium  Site served over HTTP (no encryption)
Medium  Open redirect
Medium  Missing security header: Content-Security-Policy
Low     Login form without CSRF token
Info    Server version disclosed
...
Summary: High=7, Medium=4, Low=3, Info=2
```

## How to explain it in an interview

> "It's a Python crawler that maps a site's links, then runs one small test per
> OWASP Top 10 category. For SQL injection I compare the response with and
> without a single quote and look for database error strings. For XSS I check
> whether a script payload is reflected without HTML encoding. For security
> misconfiguration I check the response headers and a short list of files that
> should never be publicly reachable. Every finding has a severity and a
> remediation note, and the results are exported to JSON."

## Honest limitations (say these out loud)

- It is **signature/heuristic based**, not a real scanner: no payload mutation,
  no time-based SQLi, no DOM XSS, no authentication-aware crawling.
- It can produce **false positives** (e.g. a page that legitimately shows an
  error message) and **false negatives** (a filtered payload that still works).
- Every finding is a *lead* that must be verified manually in Burp Suite.
- It only crawls links it can see without logging in.

## Safety

The tool sends real network traffic. Use it only on:

- `practice_target.py` (localhost, safe),
- your own domains,
- targets where you have **written permission** (internship scope, lab VMs
  like DVWA / Metasploitable, or a bug-bounty scope that names the asset).

Both the CLI and the dashboard ask for confirmation before scanning any
non-local target.

## Easy ways to extend it (good next learning steps)

1. Add a `--delay` option so requests are slower and gentler.
2. Print a Markdown report instead of JSON, ready to paste into a write-up.
3. Add more OWASP checks (e.g. IDOR on user IDs, insecure deserialization).
4. Feed the scanner's found URLs straight into Burp Suite as a scope file.
