# SQL Injection Vulnerability Scanner

> CodTech IT Solutions - Task 2: **SQL Injection Vulnerability Scanner**

| Field | Value |
|---|---|
| **Intern ID** | `CIS816` |
| **Full Name** | `S.Lakshaya` |
| **No. of Weeks** | `4 weeks` |
| **Project Name** | SQL Injection Vulnerability Scanner |
| **Project Scope** | A detection-only Python scanner that crawls a web application, finds every URL parameter and form field, and tests each one for SQL injection using error-based, boolean-based and time-based techniques. It reports the vulnerable parameter, the database type, the proof and how to fix it (console, JSON and HTML reports). A bundled intentionally vulnerable demo app lets you test it safely on your own computer. |

---

## Legal and ethical use

Only scan applications that you **own** or have **written permission** to test. Scanning other
websites is illegal. The scanner enforces this: any target that is not `localhost` is refused
unless you add `--authorized`. The scanner only **detects** problems - it never extracts, changes
or deletes data.

## How it works

| Technique | Idea | Proof the scanner looks for |
|---|---|---|
| **Error-based** | Send `'`, `"`, `')` ... to break the SQL syntax | A database error message (MySQL, PostgreSQL, SQLite, MSSQL, Oracle) in the page |
| **Boolean-based** | Send an always-true and an always-false condition (`AND 1=1` / `AND 1=2`) | TRUE page equals the normal page, FALSE page is different |
| **Time-based** (blind) | Ask the database to sleep (`SLEEP`, `pg_sleep`, `WAITFOR DELAY`) | Response is slower by the requested time, and fast again with sleep(0) |

To avoid false positives the scanner ignores text that the page simply echoes back
("You searched for ..."), skips pages that change on every load, and confirms time-based
results with a control request.

## Project structure

```
sql-injection-scanner/
├── main.py                    # entry point
├── requirements.txt           # (no packages needed - standard library only)
├── sqli_scanner/
│   ├── cli.py                 # command-line options, authorisation check
│   ├── crawler.py             # finds links and forms
│   ├── scanner.py             # the three detection techniques
│   ├── detector.py            # DB error signatures, page comparison
│   ├── payloads.py            # harmless test payloads
│   ├── http_client.py         # HTTP requests (urllib)
│   ├── reporters.py           # console / JSON / HTML reports
│   └── models.py              # Target, Response, Finding
├── vulnerable_app/app.py      # intentionally vulnerable test shop (localhost only)
├── tests/test_scanner.py      # 14 unit + integration tests
├── outputs/                   # sample reports
├── screenshots/               # output screenshots
└── docs/DOCUMENTATION.md
```

## Setup

Python 3.8+ is the only requirement (no `pip install` needed).

```bash
python --version
```

## Usage

```bash
# 1. Easiest: scan the built-in vulnerable demo app (starts and stops automatically)
python main.py --demo

# 2. Run the demo app yourself, then scan it
python -m vulnerable_app.app 8080
python main.py --url http://127.0.0.1:8080/

# 3. Scan one URL only (no crawling), all techniques
python main.py --url "http://127.0.0.1:8080/products?id=1" --no-crawl --techniques error boolean time

# 4. Save a report
python main.py --demo --format html -o report.html
python main.py --demo --format json -o report.json

# 5. Your own authorised target (needs the flag)
python main.py --url https://my-test-site.example --authorized --cookie "session=abc"
```

Useful options: `--techniques error boolean time`, `--max-pages`, `--depth`, `--sleep`,
`--throttle`, `--header`, `--fail-on-vuln` (exit code 2 for CI). See `python main.py --help`.

## Run the tests

```bash
python -m unittest discover -s tests -v
```

## Demo result

The demo shop has three vulnerable endpoints and one safe endpoint. The scanner finds all
the vulnerable parameters and does **not** flag the safe (parameterised) one:

| Endpoint | Parameter | Found by |
|---|---|---|
| `GET /products` | `id` | error-based, boolean-based |
| `GET /search` | `name` | error-based, boolean-based |
| `POST /login` | `username`, `password` | error-based |
| `GET /safe` | `id` | not vulnerable (correctly ignored) |

See `outputs/` for the reports and `screenshots/` for screenshots.

## How to fix SQL injection

Use parameterised queries (prepared statements) instead of building SQL strings, validate input,
use a least-privilege database account, and never show raw database errors to users.

```python
# VULNERABLE                                   # SAFE
db.execute(f"... WHERE id = {user_input}")     db.execute("... WHERE id = ?", (user_input,))
```

## Limitations

* Detection only; no exploitation or data extraction.
* Does not execute JavaScript, so it cannot crawl single-page apps, and it does not handle CAPTCHAs.
* Boolean-based detection needs pages that are stable between requests.
* Not a replacement for a full professional tool such as sqlmap or Burp Suite.
