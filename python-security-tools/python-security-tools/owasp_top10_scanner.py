"""
OWASP Top 10 URL Vulnerability Scanner
======================================
A small, readable web scanner written in plain Python.

What it does
------------
1. Starts from one URL and crawls the links on the same website (a few pages).
2. Runs simple checks for the most common OWASP Top 10 mistakes.
3. Prints every finding with a severity level and a short fix tip.
4. Saves the same findings to a JSON report file.

Only uses: requests (HTTP) + BeautifulSoup (reading HTML).
Everything else is the Python standard library.

The web dashboard (`scanner_web.py`) imports the `Scanner` class below,
so the command line and the website always run exactly the same checks.

IMPORTANT: only scan websites you own or have written permission to test.
Scanning other people's sites without permission is illegal.
"""

import argparse
import json
import sys
from datetime import datetime
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import requests
from bs4 import BeautifulSoup

# Hide the "insecure request" warning - we may scan sites with self-signed HTTPS.
requests.packages.urllib3.disable_warnings()

# The OWASP Top 10 (2021) categories this tool can look for.
OWASP_NAMES = {
    "A01": "A01 Broken Access Control",
    "A02": "A02 Cryptographic Failures",
    "A03": "A03 Injection",
    "A05": "A05 Security Misconfiguration",
    "A07": "A07 Identification and Authentication Failures",
    "A10": "A10 Server-Side Request Forgery (SSRF)",
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def fetch(session, url, timeout, allow_redirects=True):
    """GET a URL and never crash on network errors - return None instead."""
    try:
        return session.get(
            url, timeout=timeout, verify=False, allow_redirects=allow_redirects
        )
    except requests.RequestException:
        return None


def with_param_value(url, param, value):
    """Return the same URL but with ?param=value replaced/added."""
    parts = urlparse(url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query[param] = value
    return urlunparse(parts._replace(query=urlencode(query)))


def is_local(url):
    """True for 127.0.0.1 / localhost, used to skip the permission question."""
    host = urlparse(url).hostname or ""
    return host in ("localhost", "127.0.0.1", "::1")


# ---------------------------------------------------------------------------
# The scanner
# ---------------------------------------------------------------------------


class Scanner:
    """
    One scan of one target.

    Usage:
        scanner = Scanner("http://127.0.0.1:8000")
        report = scanner.scan()          # dict ready for JSON
    """

    # Missing headers are the easiest 'security misconfiguration' check.
    SECURITY_HEADERS = {
        "Content-Security-Policy": (
            "Medium",
            "CSP limits which scripts can run, so it blocks most XSS payloads.",
        ),
        "X-Frame-Options": (
            "Medium",
            "Without it the page can be loaded inside an iframe (clickjacking).",
        ),
        "Strict-Transport-Security": (
            "Low",
            "HSTS tells the browser to always use HTTPS for this site.",
        ),
        "X-Content-Type-Options": (
            "Low",
            "Stops the browser from guessing (sniffing) content types.",
        ),
        "Referrer-Policy": (
            "Info",
            "Controls how much URL information is sent to other sites.",
        ),
    }

    # Classic strings that appear when a database error leaks into the page.
    SQL_ERRORS = [
        "you have an error in your sql syntax",
        "sql syntax",
        "unclosed quotation mark",
        "sqlite error",
        "pg_query",
        "mysql_fetch",
        "ora-01756",
        "odbc sql server driver",
    ]

    # Parameter names that commonly accept another URL -> SSRF / open redirect.
    URL_LIKE_PARAMS = [
        "url", "uri", "link", "redirect", "next", "dest", "target", "site", "callback",
    ]

    # Files that should never be reachable from the internet.
    SENSITIVE_FILES = [".env", ".git/HEAD", "backup.zip", "phpinfo.php", "config.php.bak"]

    # Admin areas that should ask for a login before answering.
    ADMIN_PATHS = ["admin", "admin/", "dashboard", "manage"]

    CANARY = "http://example.org/buffy-canary"
    XSS_PAYLOAD = "<script>alert(1)</script>"

    def __init__(self, url, max_pages=10, timeout=8.0, progress=None):
        self.url = url if "://" in url else "http://" + url
        self.max_pages = max_pages
        self.timeout = timeout
        self.progress_callback = progress
        self.findings = []
        self.pages = []
        self.session = requests.Session()
        self.session.headers["User-Agent"] = "LearningScanner/1.0 (authorised testing only)"

    # -- plumbing ----------------------------------------------------------

    def _progress(self, percent, message):
        if self.progress_callback:
            try:
                self.progress_callback(percent, message)
            except Exception:
                pass

    def _add(self, owasp, title, severity, url, detail, fix):
        """Add one result. severity is one of: High, Medium, Low, Info."""
        self.findings.append(
            {
                "owasp": owasp,
                "category": OWASP_NAMES.get(owasp, owasp),
                "title": title,
                "severity": severity,
                "url": url,
                "detail": detail,
                "fix": fix,
            }
        )

    # -- step 1: crawl -----------------------------------------------------

    def crawl(self):
        """Visit the start page, collect same-site links, visit those too."""
        host = urlparse(self.url).netloc
        to_visit = [self.url]

        while to_visit and len(self.pages) < self.max_pages:
            page = to_visit.pop(0)
            if page in self.pages:
                continue

            response = fetch(self.session, page, self.timeout)
            if response is None:
                continue

            self.pages.append(page)
            self._progress(
                5 + int(35 * len(self.pages) / max(self.max_pages, 1)),
                f"Crawled {len(self.pages)} page(s)",
            )
            soup = BeautifulSoup(response.text, "html.parser")

            for link in soup.find_all("a", href=True):
                absolute = urljoin(page, link["href"]).split("#")[0]
                parsed = urlparse(absolute)
                # stay on the same host and only follow http/https
                if (
                    parsed.netloc == host
                    and parsed.scheme in ("http", "https")
                    and absolute not in self.pages
                    and absolute not in to_visit
                ):
                    to_visit.append(absolute)

        return self.pages

    def forms_on_page(self, page):
        """Return the <form> tags of a page (used by the auth/form checks)."""
        response = fetch(self.session, page, self.timeout)
        if response is None:
            return []
        soup = BeautifulSoup(response.text, "html.parser")
        return soup.find_all("form")

    # -- step 2: the checks ------------------------------------------------

    def check_https(self):
        """A.02 Cryptographic failures - is the site using plain HTTP?"""
        if urlparse(self.url).scheme == "http":
            self._add(
                "A02",
                "Site served over HTTP (no encryption)",
                "Medium",
                self.url,
                "Traffic travels in clear text. Login data, cookies and tokens can be read on the network.",
                "Serve the site only over HTTPS and redirect HTTP to HTTPS.",
            )

    def check_security_headers(self):
        """A.05 Security misconfiguration - missing defensive headers."""
        response = fetch(self.session, self.url, self.timeout)
        if response is None:
            return

        for header, (severity, why) in self.SECURITY_HEADERS.items():
            if header not in response.headers:
                self._add(
                    "A05",
                    f"Missing security header: {header}",
                    severity,
                    self.url,
                    why,
                    f"Add the {header} response header.",
                )

        # Server/version banners help attackers pick exploits.
        banner = response.headers.get("Server", "")
        if any(char.isdigit() for char in banner):
            self._add(
                "A05",
                "Server version disclosed",
                "Info",
                self.url,
                f"Server header reveals software and version: '{banner}'.",
                "Hide or generalise the Server header.",
            )

        self.check_cookie_flags(response)

    def check_cookie_flags(self, response):
        """A.07 - session cookies without HttpOnly/Secure can be stolen."""
        raw_headers = getattr(getattr(response, "raw", None), "headers", None)
        set_cookie = []
        if raw_headers is not None and hasattr(raw_headers, "getlist"):
            set_cookie = raw_headers.getlist("Set-Cookie")

        loose = []
        for cookie in set_cookie:
            lowered = cookie.lower()
            missing = []
            if "httponly" not in lowered:
                missing.append("HttpOnly")
            if urlparse(self.url).scheme == "https" and "secure" not in lowered:
                missing.append("Secure")
            if missing:
                loose.append((cookie.split("=")[0].strip(), missing))

        for name, missing in loose:
            self._add(
                "A07",
                f"Cookie without {'/'.join(missing)} flag: {name}",
                "Low",
                self.url,
                f"The cookie '{name}' is missing the {', '.join(missing)} flag.",
                "Set the HttpOnly and Secure flags on session cookies.",
            )

    def check_sensitive_files(self):
        """A.02 / A.05 - exposed config, backup or VCS files."""
        base = self.url if self.url.endswith("/") else self.url + "/"
        for path in self.SENSITIVE_FILES:
            url = urljoin(base, path)
            response = fetch(self.session, url, self.timeout)
            if response is None:
                continue
            if response.status_code == 200 and "404" not in response.text[:200].lower():
                self._add(
                    "A05",
                    f"Sensitive file exposed: /{path}",
                    "High",
                    url,
                    "The server returned this file with HTTP 200.",
                    "Move secrets out of the web root and block these paths in the web server config.",
                )

    def check_admin_paths(self):
        """A.01 Broken access control - admin pages answering without a login."""
        base = self.url if self.url.endswith("/") else self.url + "/"
        for path in self.ADMIN_PATHS:
            url = urljoin(base, path)
            response = fetch(self.session, url, self.timeout, allow_redirects=False)
            if response is None:
                continue
            if response.status_code == 200 and "login" not in response.text[:500].lower():
                self._add(
                    "A01",
                    f"Admin area reachable: /{path}",
                    "High",
                    url,
                    "The admin page answered 200 without redirecting to a login form.",
                    "Require authentication on every admin route and verify the check on the server.",
                )

    def test_sqli(self, page):
        """A.03 Injection - send a single quote and look for SQL errors."""
        for param, _ in parse_qsl(urlparse(page).query):
            test_url = with_param_value(page, param, "'")
            response = fetch(self.session, test_url, self.timeout)
            if response is None:
                continue

            body = response.text.lower()
            for error in self.SQL_ERRORS:
                if error in body:
                    self._add(
                        "A03",
                        "Possible SQL Injection",
                        "High",
                        test_url,
                        f"Parameter '{param}' caused a database error ('{error}') in the response.",
                        "Use parameterised queries / prepared statements and never build SQL with strings.",
                    )
                    break  # one finding per parameter is enough

    def test_xss(self, page):
        """A.03 Injection - send a script tag and see if the page echoes it raw."""
        for param, _ in parse_qsl(urlparse(page).query):
            test_url = with_param_value(page, param, self.XSS_PAYLOAD)
            response = fetch(self.session, test_url, self.timeout)
            if response is None:
                continue

            # If the exact payload comes back, the app did not encode the input.
            if self.XSS_PAYLOAD in response.text:
                self._add(
                    "A03",
                    "Possible Reflected XSS",
                    "High",
                    test_url,
                    f"Parameter '{param}' reflected the payload without encoding it.",
                    "HTML-encode all output and validate/escape user input.",
                )

    def test_ssrf_and_redirect(self, page):
        """A.10 SSRF / open redirect - param takes a URL, does the server follow it?"""
        for param, _ in parse_qsl(urlparse(page).query):
            if param.lower() not in self.URL_LIKE_PARAMS:
                continue

            test_url = with_param_value(page, param, self.CANARY)
            # do NOT follow the redirect - we want to read the Location header
            response = fetch(self.session, test_url, self.timeout, allow_redirects=False)
            if response is None:
                continue

            location = response.headers.get("Location", "")
            if self.CANARY in location:
                self._add(
                    "A10",
                    "Open redirect",
                    "Medium",
                    test_url,
                    f"Parameter '{param}' forwarded the browser to an external URL.",
                    "Only allow relative paths or validate against an allow-list of domains.",
                )
            else:
                self._add(
                    "A10",
                    "URL parameter - check for SSRF",
                    "Low",
                    test_url,
                    f"Parameter '{param}' looks like it accepts a URL. Test manually with an internal address.",
                    "Allow-list outbound destinations and block internal IP ranges.",
                )

    def check_forms(self):
        """A.07 Authentication failures - insecure login forms, missing CSRF tokens."""
        for page in self.pages:
            page_is_http = urlparse(page).scheme == "http"
            for form in self.forms_on_page(page):
                inputs = {i.get("name", "") for i in form.find_all("input")}
                action = (form.get("action") or page).strip()
                action_url = urljoin(page, action)

                has_password = any("password" in name.lower() for name in inputs)

                if has_password and page_is_http:
                    self._add(
                        "A07",
                        "Password form on an HTTP page",
                        "High",
                        page,
                        "Credentials typed into this form are sent unencrypted.",
                        "Serve the login page over HTTPS only.",
                    )

                if has_password and urlparse(action_url).scheme == "http":
                    self._add(
                        "A07",
                        "Password form posts to an HTTP URL",
                        "High",
                        action_url,
                        "The form action uses HTTP, so the password leaves in clear text.",
                        "Point the form action at an HTTPS URL.",
                    )

                token_present = any(
                    "csrf" in name.lower() or "token" in name.lower() for name in inputs
                )
                if has_password and not token_present:
                    self._add(
                        "A07",
                        "Login form without CSRF token",
                        "Low",
                        page,
                        "No hidden CSRF token field was found in the form.",
                        "Add a per-session CSRF token and verify it on the server.",
                    )

    # -- step 3: run everything -------------------------------------------

    def scan(self):
        """Crawl, run every check, and return the report as a dict."""
        self._progress(2, "Starting crawl")
        self.crawl()

        self._progress(45, "Checking transport and headers")
        self.check_https()
        self.check_security_headers()

        self._progress(55, "Checking exposed files and admin areas")
        self.check_sensitive_files()
        self.check_admin_paths()

        # Parameter-based tests only make sense on URLs with a query string.
        urls_with_params = [page for page in self.pages if urlparse(page).query]
        for index, page in enumerate(urls_with_params):
            self._progress(
                65 + int(20 * (index + 1) / max(len(urls_with_params), 1)),
                f"Testing parameters on {page}",
            )
            self.test_sqli(page)
            self.test_xss(page)
            self.test_ssrf_and_redirect(page)

        self._progress(90, "Checking login forms")
        self.check_forms()

        self._sort()
        self._progress(100, "Scan complete")
        return self.report()

    def _sort(self):
        order = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
        self.findings.sort(key=lambda f: order.get(f["severity"], 9))

    def counts(self):
        counts = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for finding in self.findings:
            counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
        return counts

    def report(self):
        return {
            "target": self.url,
            "scanned_at": datetime.now().isoformat(timespec="seconds"),
            "pages_crawled": len(self.pages),
            "pages": self.pages,
            "counts": self.counts(),
            "findings": self.findings,
        }


# ---------------------------------------------------------------------------
# Step 4: the command line interface
# ---------------------------------------------------------------------------


def print_report(report):
    """Print findings sorted by severity, plus a short summary line."""
    print()
    print("=" * 70)
    print(f"Scan report for {report['target']}")
    print(f"Pages crawled: {report['pages_crawled']}   |   Findings: {len(report['findings'])}")
    print("=" * 70)

    if not report["findings"]:
        print("No issues found by the checks in this tool.")
        return

    for number, finding in enumerate(report["findings"], start=1):
        print(f"\n[{number}] {finding['severity']:<6} {finding['title']}  ({finding['owasp']})")
        print(f"    URL   : {finding['url']}")
        print(f"    Detail: {finding['detail']}")
        print(f"    Fix   : {finding['fix']}")

    print("\nSummary:", ", ".join(f"{k}={v}" for k, v in report["counts"].items()))


def save_json(report, path):
    """Write the findings to a JSON file so they can be shared."""
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    print(f"JSON report saved to: {path}")


def main():
    parser = argparse.ArgumentParser(
        description="Simple OWASP Top 10 scanner (educational use only)."
    )
    parser.add_argument("url", help="Target URL, e.g. http://127.0.0.1:8000")
    parser.add_argument("--max-pages", type=int, default=10, help="How many pages to crawl")
    parser.add_argument("--timeout", type=float, default=8.0, help="Request timeout in seconds")
    parser.add_argument("--json", default="report.json", help="Where to save the JSON report")
    parser.add_argument("--yes", action="store_true", help="Skip the permission question")
    args = parser.parse_args()

    url = args.url if "://" in args.url else "http://" + args.url

    if not is_local(url) and not args.yes:
        print(f"You are about to scan: {url}")
        answer = input("Do you own this site or have written permission? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("Stopped - permission is required.")
            return 1

    scanner = Scanner(url, args.max_pages, args.timeout)
    print(f"[*] Crawling {url} ...")
    report = scanner.scan()
    print(f"[*] Crawled {report['pages_crawled']} page(s), checks finished.")

    print_report(report)
    save_json(report, args.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
