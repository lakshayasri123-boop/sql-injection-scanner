"""INTENTIONALLY VULNERABLE demo web shop - for testing the scanner ONLY.

* It listens on 127.0.0.1 (your own computer) and is never reachable from outside.
* Never copy this code into a real application.

Endpoints
  /products?id=1     numeric injection       (VULNERABLE: SQL built with an f-string)
  /search?name=...   string injection        (VULNERABLE, also prints the search text back)
  /login  (POST)     username / password     (VULNERABLE)
  /safe?id=1         parameterised query     (SAFE - the scanner must NOT flag this)

Run it by hand:  python -m vulnerable_app.app 8080
"""

import html
import sqlite3
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PAGE = ("<!doctype html><html><head><meta charset='utf-8'><title>{title}</title></head><body>"
        "<h1>{title}</h1>{body}<hr><small>Demo shop - intentionally vulnerable test application"
        "</small></body></html>")

HOME = """
<p>Welcome to the demo shop.</p>
<ul>
  <li><a href="/products?id=1">Product 1</a></li>
  <li><a href="/search?name=Laptop">Search for a Laptop</a></li>
  <li><a href="/safe?id=1">Product 1 (safe version)</a></li>
</ul>
<h3>Login</h3>
<form method="post" action="/login">
  <input name="username" type="text"> <input name="password" type="password">
  <input type="submit" value="Login">
</form>
"""


def make_database():
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.executescript("""
        CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price REAL);
        CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT);
        INSERT INTO products VALUES (1,'Laptop',55000),(2,'Phone',20000),
                                    (3,'Headphones',2500),(4,'Keyboard',1500);
        INSERT INTO users VALUES (1,'admin','s3cret'),(2,'guest','guest');
    """)
    return db


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):      # keep the terminal quiet
        pass

    # ----------------------------------------------------------------- helpers
    def _send(self, code, title, body):
        data = PAGE.format(title=title, body=body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _query(self, sql, args=()):
        with self.server.lock:
            return self.server.db.execute(sql, args).fetchall()

    @staticmethod
    def _table(rows):
        if not rows:
            return "<p>No products found.</p>"
        cells = "".join(f"<tr><td>{r[0]}</td><td>{html.escape(str(r[1]))}</td><td>{r[2]}</td></tr>"
                        for r in rows)
        return f"<table border='1'><tr><th>ID</th><th>Name</th><th>Price</th></tr>{cells}</table>"

    def _db_error(self, exc):
        # BAD PRACTICE (on purpose): showing raw database errors to the user.
        message = f"sqlite3.{type(exc).__name__}: {exc}"
        self._send(500, "Database error", f"<pre>{html.escape(message)}</pre>")

    # ------------------------------------------------------------------- routes
    def do_GET(self):
        url = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        try:
            if url.path == "/":
                self._send(200, "Demo Shop", HOME)
            elif url.path == "/products":
                # VULNERABLE: user input pasted straight into the SQL text
                rows = self._query(f"SELECT id, name, price FROM products WHERE id = {q.get('id', '1')}")
                self._send(200, "Product", self._table(rows))
            elif url.path == "/search":
                name = q.get("name", "")
                # VULNERABLE: user input pasted straight into the SQL text
                rows = self._query(f"SELECT id, name, price FROM products WHERE name = '{name}'")
                self._send(200, "Search", f"<p>Results for: {html.escape(name)}</p>" + self._table(rows))
            elif url.path == "/safe":
                # SAFE: parameterised query - input is never part of the SQL text
                rows = self._query("SELECT id, name, price FROM products WHERE id = ?", (q.get("id", "1"),))
                self._send(200, "Product (safe)", self._table(rows))
            else:
                self._send(404, "Not found", "<p>Page not found.</p>")
        except sqlite3.Error as exc:
            self._db_error(exc)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        if urlparse(self.path).path != "/login":
            return self._send(404, "Not found", "<p>Page not found.</p>")
        user, password = form.get("username", ""), form.get("password", "")
        try:
            # VULNERABLE: classic login query built with string formatting
            rows = self._query(f"SELECT id FROM users WHERE username = '{user}' AND password = '{password}'")
        except sqlite3.Error as exc:
            return self._db_error(exc)
        if rows:
            self._send(200, "Login", f"<p>Welcome back, {html.escape(user)}!</p>")
        else:
            self._send(200, "Login", "<p>Invalid credentials.</p>")


def start_server(host="127.0.0.1", port=0):
    """Start the app in a background thread. port=0 picks any free port."""
    server = ThreadingHTTPServer((host, port), Handler)
    server.db = make_database()
    server.lock = threading.Lock()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


if __name__ == "__main__":
    chosen = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    srv = ThreadingHTTPServer(("127.0.0.1", chosen), Handler)
    srv.db, srv.lock = make_database(), threading.Lock()
    print(f"Vulnerable demo app running on http://127.0.0.1:{chosen}/  (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
