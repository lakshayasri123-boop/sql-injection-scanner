"""Plain data classes shared by the crawler, scanner and reporters."""

from dataclasses import dataclass, asdict

# Lower number = more serious. Used to sort the report.
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass
class Target:
    """One endpoint that takes input: a URL, an HTTP method and its parameters."""

    method: str          # GET or POST
    url: str             # URL without the query string
    params: dict         # parameter name -> normal (non-malicious) value
    source: str = ""     # where we found it (start URL, link, form)

    @property
    def key(self):
        """Used to avoid scanning the same endpoint twice."""
        return (self.method, self.url, tuple(sorted(self.params)))


@dataclass
class Response:
    """What the HTTP client returns for one request."""

    status: int          # HTTP status, 0 if the request failed completely
    text: str            # response body
    elapsed: float       # seconds the request took
    error: str = ""      # network error message, if any


@dataclass
class Finding:
    """One confirmed SQL injection point."""

    technique: str       # error / boolean / time
    severity: str        # CRITICAL / HIGH / MEDIUM / LOW
    confidence: str      # High / Medium
    method: str
    url: str
    parameter: str
    payload: str         # the harmless test payload that proved it
    evidence: str        # what we saw in the response
    description: str
    recommendation: str
    dbms: str = "unknown"

    def to_dict(self) -> dict:
        return asdict(self)
