"""Command-line interface."""

import argparse
import sys
from urllib.parse import urlsplit

from .crawler import collect_targets
from .http_client import LOOPBACK, HttpClient
from .reporters import FORMATS
from .scanner import Scanner

AUTH_MESSAGE = """\
[!] This target is not on your own computer (localhost).
    Scanning a website you do not own or have written permission to test is illegal.
    If you ARE authorised (your own site, a lab, or a written agreement), run again
    with the flag  --authorized  to confirm that.
    No requests were sent."""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sqli-scanner",
        description="Detection-only SQL injection scanner. Only test systems you are authorised to test.")
    p.add_argument("--url", help="Start URL, e.g. http://127.0.0.1:8080/products?id=1")
    p.add_argument("--demo", action="store_true",
                   help="Start the built-in vulnerable test app on localhost and scan it")
    p.add_argument("--authorized", action="store_true",
                   help="Confirm you have permission to test a non-local target")
    p.add_argument("--techniques", nargs="+", choices=["error", "boolean", "time"],
                   default=["error", "boolean"],
                   help="Detection techniques (default: error boolean). 'time' is slower")
    p.add_argument("--no-crawl", action="store_true", help="Only test the parameters in --url")
    p.add_argument("--max-pages", type=int, default=20, help="Max pages to crawl (default 20)")
    p.add_argument("--depth", type=int, default=2, help="Crawl depth (default 2)")
    p.add_argument("--sleep", type=int, default=3, help="Seconds for time-based payloads (default 3)")
    p.add_argument("--timeout", type=float, default=15.0, help="Request timeout in seconds")
    p.add_argument("--throttle", type=float, default=0.0, help="Pause between requests in seconds")
    p.add_argument("--cookie", help="Cookie header, e.g. 'session=abc123' (to scan logged-in pages)")
    p.add_argument("--header", action="append", default=[], metavar="'Name: value'",
                   help="Extra HTTP header (repeatable)")
    p.add_argument("--format", choices=list(FORMATS), default="console", help="Report format")
    p.add_argument("--output", "-o", help="Write the report to a file")
    p.add_argument("--fail-on-vuln", action="store_true",
                   help="Exit with code 2 if any injection is found (for CI)")
    p.add_argument("--quiet", "-q", action="store_true", help="Do not print progress lines")
    return p


def parse_headers(args) -> dict:
    headers = {}
    for item in args.header:
        name, _, value = item.partition(":")
        if value:
            headers[name.strip()] = value.strip()
    if args.cookie:
        headers["Cookie"] = args.cookie
    return headers


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.demo and not args.url:
        parser.error("give --url <address> or use --demo")

    server = None
    if args.demo:
        from vulnerable_app.app import start_server
        server = start_server()
        url = f"http://127.0.0.1:{server.server_address[1]}/"
    else:
        url = args.url
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            parser.error("--url must start with http:// or https://")
        if parts.hostname not in LOOPBACK and not args.authorized:
            print(AUTH_MESSAGE, file=sys.stderr)
            return 1

    progress = None if args.quiet else (lambda msg: print(f"[*] {msg}", file=sys.stderr))
    try:
        client = HttpClient(args.timeout, parse_headers(args), args.throttle)
        if progress:
            progress(f"Crawling {url}")
        targets = collect_targets(client, url, not args.no_crawl, args.max_pages, args.depth)
        scanner = Scanner(client, args.techniques, args.sleep, progress)
        result = scanner.scan(targets, url)
    finally:
        if server:
            server.shutdown()
            server.server_close()

    report = FORMATS[args.format](result)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
        print(f"Report written to {args.output}")
    else:
        print(report)

    return 2 if (args.fail_on_vuln and result.findings) else 0


if __name__ == "__main__":
    sys.exit(main())
