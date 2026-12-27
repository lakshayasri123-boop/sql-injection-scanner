"""Tiny HTTP client built on the standard library (no pip packages needed)."""

import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit, urlunsplit
from urllib.request import ProxyHandler, Request, build_opener

from .models import Response

MAX_BODY = 500_000  # never read more than ~500 KB of a page
LOOPBACK = {"localhost", "127.0.0.1", "::1"}


class HttpClient:
    def __init__(self, timeout=10.0, headers=None, throttle=0.0):
        self.timeout = timeout
        self.throttle = throttle          # seconds to wait before every request
        self.request_count = 0
        self.headers = {"User-Agent": "SQLiScanner/1.0 (educational security scanner)"}
        self.headers.update(headers or {})
        self._default_opener = build_opener()                # honours system proxy
        self._direct_opener = build_opener(ProxyHandler({}))  # never uses a proxy

    def request(self, method, url, params=None) -> Response:
        """Send a request. params=None means 'use the URL exactly as it is'."""
        method = method.upper()
        data = None
        if params is not None:
            if method == "GET":
                parts = urlsplit(url)
                url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(params), ""))
            else:
                data = urlencode(params).encode()

        request = Request(url, data=data, method=method, headers=dict(self.headers))
        if data is not None:
            request.add_header("Content-Type", "application/x-www-form-urlencoded")

        host = urlsplit(url).hostname or ""
        opener = self._direct_opener if host in LOOPBACK else self._default_opener

        if self.throttle:
            time.sleep(self.throttle)
        self.request_count += 1
        started = time.monotonic()
        try:
            with opener.open(request, timeout=self.timeout) as resp:
                body, status = resp.read(MAX_BODY), resp.status
        except HTTPError as exc:          # 4xx / 5xx pages still contain useful text
            body, status = exc.read(MAX_BODY), exc.code
        except (URLError, OSError, ValueError) as exc:   # includes timeouts
            return Response(0, "", time.monotonic() - started, str(exc))
        return Response(status, body.decode("utf-8", "replace"), time.monotonic() - started)
