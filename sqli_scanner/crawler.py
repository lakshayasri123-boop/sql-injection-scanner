"""Finds the places where a site accepts input (links with ?query and forms)."""

from collections import deque
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from .models import Target

# Form fields that are not text input.
SKIP_TYPES = {"submit", "button", "image", "file", "reset", "checkbox", "radio"}
# Files that can never contain forms.
STATIC_EXT = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg",
              ".pdf", ".zip", ".mp4", ".woff", ".woff2")


class PageParser(HTMLParser):
    """Collects <a href> links and <form> definitions from one HTML page."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.forms = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = {"action": a.get("action") or "",
                          "method": (a.get("method") or "GET").upper(), "inputs": {}}
        elif tag in ("input", "textarea", "select") and self._form is not None and a.get("name"):
            if (a.get("type") or "text").lower() not in SKIP_TYPES:
                # empty fields get a harmless default so the form can be submitted
                self._form["inputs"][a["name"]] = a.get("value") or "test"

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def _base(url: str) -> str:
    """URL without query string and fragment."""
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path, "", ""))


def collect_targets(client, start_url, crawl=True, max_pages=20, max_depth=2):
    """Return a list of Target objects to test.

    1. Parameters already present in start_url are always included.
    2. If crawl=True we follow same-site links (breadth-first) and collect
       every link with parameters plus every form.
    """
    targets = {}

    def add(target):
        targets.setdefault(target.key, target)   # keep the first one seen

    start_params = dict(parse_qsl(urlsplit(start_url).query, keep_blank_values=True))
    if start_params:
        add(Target("GET", _base(start_url), start_params, "start URL"))
    if not crawl:
        return list(targets.values())

    origin = urlsplit(start_url).netloc
    seen = set()
    queue = deque([(start_url, 0)])

    while queue and len(seen) < max_pages:
        url, depth = queue.popleft()
        if url in seen:
            continue
        seen.add(url)

        resp = client.request("GET", url)
        if resp.status == 0 or not resp.text:
            continue
        parser = PageParser()
        try:
            parser.feed(resp.text)
        except Exception:      # broken HTML should never stop the scan
            continue

        for href in parser.links:
            link = urljoin(url, href).split("#")[0]
            parts = urlsplit(link)
            if parts.scheme not in ("http", "https") or parts.netloc != origin:
                continue
            if parts.path.lower().endswith(STATIC_EXT):
                continue
            if parts.query:
                params = dict(parse_qsl(parts.query, keep_blank_values=True))
                add(Target("GET", _base(link), params, f"link on {urlsplit(url).path or '/'}"))
            if depth < max_depth:
                queue.append((link, depth + 1))

        for form in parser.forms:
            if form["inputs"]:
                action = urljoin(url, form["action"]).split("#")[0]
                if urlsplit(action).netloc == origin:
                    add(Target(form["method"], _base(action), dict(form["inputs"]),
                               f"form on {urlsplit(url).path or '/'}"))
    return list(targets.values())
