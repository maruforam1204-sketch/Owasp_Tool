"""
Practice target - a deliberately insecure website for testing the scanner.
========================================================================
Run this on your own machine and scan it:

    python practice_target.py               # then open http://127.0.0.1:8000
    python owasp_top10_scanner.py http://127.0.0.1:8000
    python scanner_web.py                   # or use the web dashboard

Every "bug" here is fake and on purpose: reflected input, a SQL error text,
an exposed .env file, an open redirect, a login form with no CSRF token.
It listens on 127.0.0.1 only, so nobody else can reach it.
"""

from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

PORT = 8000

HOME = """<!doctype html>
<html><head><title>Practice Target</title></head><body>
<h1>Practice Target</h1>
<p>A tiny fake site with on-purpose security mistakes.</p>
<ul>
  <li><a href="/search?q=hello">Search</a></li>
  <li><a href="/user?id=1">User profile</a></li>
  <li><a href="/redirect?next=/about">Redirect</a></li>
  <li><a href="/login">Login</a></li>
  <li><a href="/about">About</a></li>
</ul>
</body></html>"""

LOGIN_FORM = """<!doctype html>
<html><body>
<h1>Login</h1>
<form action="/login" method="post">
  <input type="text" name="username" placeholder="username">
  <input type="password" name="password" placeholder="password">
  <button type="submit">Sign in</button>
</form>
</body></html>"""


class PracticeHandler(BaseHTTPRequestHandler):
    # no security headers at all - that is one of the findings
    def send_page(self, body, status=200, extra_headers=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        params = parse_qs(parsed.query)

        if path == "/":
            self.send_page(HOME)

        elif path == "/search":
            query = params.get("q", [""])[0]
            # BUG 1: user input is pasted into the page without escaping (XSS)
            # BUG 2: a quote character leaks a database error (SQL injection)
            error = ""
            if "'" in query:
                error = "<p>Error: You have an error in your SQL syntax near '''</p>"
            self.send_page(
                f"<html><body><h1>Results for {query}</h1>{error}"
                f"<p>No results found.</p></body></html>"
            )

        elif path == "/user":
            user_id = params.get("id", ["1"])[0]
            self.send_page(f"<html><body><h1>User {user_id}</h1></body></html>")

        elif path == "/redirect":
            # BUG 3: open redirect - any URL in ?next= is followed
            target = params.get("next", ["/"] )[0]
            self.send_page("<html><body>Redirecting...</body></html>",
                           status=302, extra_headers={"Location": target})

        elif path == "/login":
            self.send_page(LOGIN_FORM)

        elif path == "/about":
            self.send_page("<html><body><h1>About</h1><p>Learning site.</p></body></html>")

        elif path == "/.env":
            # BUG 4: secrets file reachable from the web
            self.send_page("DB_PASSWORD=fake-password\nAPI_KEY=fake-key\n", status=200)

        elif path == "/admin":
            # BUG 5: administration page with no login check
            self.send_page("<html><body><h1>Admin panel</h1></body></html>")

        else:
            self.send_page("<html><body>404 Not Found</body></html>", status=404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)  # read and throw away the form data
        self.send_page("<html><body><h1>Wrong username or password</h1></body></html>")

    def log_message(self, *args):
        pass  # keep the console quiet


if __name__ == "__main__":
    print(f"Practice target running at http://127.0.0.1:{PORT}")
    print("Press Ctrl+C to stop.")
    HTTPServer(("127.0.0.1", PORT), PracticeHandler).serve_forever()
