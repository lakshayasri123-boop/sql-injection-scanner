"""Helpers that decide whether a response shows signs of SQL injection."""

import difflib
import html
import re
from urllib.parse import quote, quote_plus

# Typical error messages printed by each database when the SQL syntax is broken.
DB_ERRORS = {
    "MySQL": [
        r"you have an error in your sql syntax", r"warning.{0,20}mysql",
        r"mysqli?_sql_exception", r"mysql_fetch", r"for the right syntax to use near",
    ],
    "PostgreSQL": [
        r"unterminated quoted string at or near", r"pg_query\(\)", r"psqlexception",
        r"syntax error at or near", r"org\.postgresql",
    ],
    "SQLite": [
        r"sqlite3\.\w*error", r"sqlite_error", r"unrecognized token",
        r"sqlite error", r"near \"[^\"]*\": syntax error",
    ],
    "MSSQL": [
        r"unclosed quotation mark after the character string",
        r"microsoft ole db provider for sql server", r"incorrect syntax near",
        r"\[sql server\]", r"odbc sql server driver",
    ],
    "Oracle": [r"ora-\d{5}", r"quoted string not properly terminated", r"oracle error"],
}

_COMPILED = {db: [re.compile(p, re.IGNORECASE) for p in pats] for db, pats in DB_ERRORS.items()}

# Pages are compared only up to this many characters (keeps comparison fast).
MAX_COMPARE = 20000


def find_db_error(text: str):
    """Return (dbms, snippet) if the text contains a database error, else None."""
    for dbms, patterns in _COMPILED.items():
        for pattern in patterns:
            match = pattern.search(text)
            if match:
                start = max(0, match.start() - 20)
                # unescape so "&quot;" shows as '"' in the report
                snippet = " ".join(html.unescape(text[start:match.end() + 70]).split())
                return dbms, snippet
    return None


def _variants(value: str):
    """The different ways a value can be echoed back inside a page."""
    return [value, html.escape(value), html.escape(value, quote=False),
            quote(value), quote_plus(value)]


def normalize(text: str, injected: str, original: str) -> str:
    """Remove 'reflection'.

    Some pages print what you searched for ("Results for: <input>"). That would
    make every payload look like a different page. We swap the injected value
    back to the original value so only REAL differences remain.
    """
    if injected != original:
        pairs = sorted(zip(_variants(injected), _variants(original)),
                       key=lambda pair: -len(pair[0]))
        for inj, orig in pairs:
            if inj:
                text = text.replace(inj, orig)
    return text[:MAX_COMPARE]


def similarity(a: str, b: str) -> float:
    """0.0 (completely different) .. 1.0 (identical)."""
    if a == b:
        return 1.0
    return difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()
