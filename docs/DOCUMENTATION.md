# Documentation - SQL Injection Vulnerability Scanner

## 1. Objective
Automatically find SQL injection vulnerabilities in a web application and explain how to fix them.

## 2. Architecture

```
CLI (cli.py)
  -> Crawler (crawler.py): start URL -> list of Targets (method, url, parameters)
  -> Scanner (scanner.py): for every parameter run error / boolean / time checks
       uses Detector (detector.py) to compare pages and spot DB errors
       uses HttpClient (http_client.py) for requests, Payloads (payloads.py) for test strings
  -> Reporters (reporters.py): console / JSON / HTML
```

## 3. Detection logic

**Error-based.** Append a quote-type payload to the parameter. If the response now contains a
database error signature (for example `You have an error in your SQL syntax`, `sqlite3.OperationalError`,
`ORA-00933`) that the normal page did not have, the parameter is injectable. The database type is
read from the matching signature.

**Boolean-based.** Request the normal page twice (must be ~identical, otherwise the page is too
dynamic and the test is skipped). Then send `value AND 1=1` (TRUE) and `value AND 1=2` (FALSE),
in four syntax variants (string, numeric, comment, double quote). A finding needs
similarity(TRUE, normal) >= 0.99 and similarity(FALSE, normal) < 0.98.

**Time-based.** Send a database sleep for N seconds (MySQL `SLEEP`, PostgreSQL `pg_sleep`,
MSSQL `WAITFOR DELAY`). If the response is at least 0.8 x N seconds slower than normal, repeat with
sleep(0); a finding is reported only if that control request is fast again. Off by default because it is slow.

**Reflection handling.** If a page prints the input back, every payload would look "different".
`normalize()` replaces the injected text with the original value (also HTML- and URL-escaped forms)
before comparing pages.

## 4. Severity

| Technique | Severity | Reason |
|---|---|---|
| Boolean-based | CRITICAL | Input is proven to be evaluated as SQL |
| Time-based | CRITICAL | Same, but blind (medium confidence) |
| Error-based | HIGH | DB error leaked; injection very likely |

## 5. Safety design
* Detection only: payloads never read, modify or delete data.
* Non-local targets are refused unless `--authorized` is passed.
* `--throttle` slows requests; the crawler stays on the same host and has page limits.
* The demo app listens on `127.0.0.1` only.

## 6. Testing
`tests/test_scanner.py` has 14 tests: signature detection, reflection removal, HTML parsing,
time-based detection with a fake server, false-positive checks, real scans of the demo app
(including a safe endpoint that must not be flagged), the authorisation gate and the CLI.

## 7. Future improvements
* UNION-based detection and header / cookie injection points
* JSON API bodies, authentication helpers, parallel scanning
* More DBMS payloads, SARIF export for CI tools
