"""The scanning engine: tries each parameter with three detection techniques."""

import statistics
import time
from urllib.parse import urlsplit

from .detector import find_db_error, normalize, similarity
from .models import SEVERITY_ORDER, Finding
from .payloads import BOOLEAN_PAIRS, ERROR_PAYLOADS, TIME_PAYLOADS

# technique -> (severity, confidence)
RATINGS = {"error": ("HIGH", "High"), "boolean": ("CRITICAL", "High"), "time": ("CRITICAL", "Medium")}

STABLE = 0.99   # two normal requests must be this similar, else the page is too dynamic
SAME = 0.99     # "looks like the normal page"
DIFF = 0.98     # "looks different from the normal page"

DESCRIPTIONS = {
    "error": "Special characters broke the SQL query and the application leaked a "
             "database error message, so user input is placed directly into SQL.",
    "boolean": "Adding an always-true condition left the page unchanged while an "
               "always-false condition changed it, so the input is evaluated as SQL.",
    "time": "A database sleep command made the response slower by the requested "
            "time, so the input is evaluated as SQL (blind injection).",
}
RECOMMENDATION = ("Use parameterised queries / prepared statements (never build SQL by "
                  "string concatenation), validate input, run the database account with "
                  "least privilege and hide database errors from users.")


class ScanResult:
    """Everything produced by one scan."""

    def __init__(self, start_url, techniques, targets, findings, errors,
                 requests, duration, parameters_tested):
        self.start_url = start_url
        self.techniques = list(techniques)
        self.targets = targets
        self.findings = sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.url, f.parameter))
        self.errors = errors
        self.requests = requests
        self.duration = duration
        self.parameters_tested = parameters_tested

    def counts(self) -> dict:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.findings:
            counts[f.severity] += 1
        return counts


class Scanner:
    def __init__(self, client, techniques=("error", "boolean"), sleep_seconds=3, progress=None):
        self.client = client
        self.techniques = tuple(techniques)
        self.sleep_seconds = sleep_seconds
        self.progress = progress          # optional function(str) to print progress

    # ------------------------------------------------------------------ public
    def scan(self, targets, start_url="") -> ScanResult:
        started = time.monotonic()
        findings, errors, tested = [], [], 0
        for target in targets:
            for param in target.params:
                tested += 1
                if self.progress:
                    self.progress(f"Testing {target.method} {urlsplit(target.url).path} "
                                  f"parameter '{param}'")
                try:
                    findings.extend(self._scan_param(target, param))
                except Exception as exc:  # noqa: BLE001 - one bad page must not stop the scan
                    errors.append(f"{target.method} {target.url} [{param}]: {exc}")
        return ScanResult(start_url, self.techniques, targets, findings, errors,
                          self.client.request_count, time.monotonic() - started, tested)

    # ----------------------------------------------------------------- helpers
    def _send(self, target, param, value):
        """Send the request with ONE parameter replaced by `value`."""
        params = dict(target.params)
        params[param] = value
        return self.client.request(target.method, target.url, params)

    def _finding(self, technique, target, param, payload, evidence, dbms="unknown"):
        severity, confidence = RATINGS[technique]
        return Finding(technique, severity, confidence, target.method, target.url, param,
                       payload, evidence, DESCRIPTIONS[technique], RECOMMENDATION, dbms)

    def _scan_param(self, target, param):
        original = str(target.params[param])
        baseline = self._send(target, param, original)
        if baseline.error:
            raise RuntimeError(f"request failed: {baseline.error}")

        found = []
        if "error" in self.techniques:
            found += self._error_based(target, param, original, baseline)
        if "boolean" in self.techniques:
            found += self._boolean_based(target, param, original, baseline)
        if "time" in self.techniques:
            found += self._time_based(target, param, original, baseline)
        return found

    # -------------------------------------------------------------- techniques
    def _error_based(self, target, param, original, baseline):
        if find_db_error(baseline.text):
            return []     # the normal page already shows DB errors, we cannot tell the difference
        for payload in ERROR_PAYLOADS:
            resp = self._send(target, param, original + payload)
            hit = find_db_error(resp.text)
            if hit:
                dbms, snippet = hit
                return [self._finding("error", target, param, original + payload,
                                      f"Response contains: ...{snippet}...", dbms)]
        return []

    def _boolean_based(self, target, param, original, baseline):
        base = normalize(baseline.text, original, original)
        again = self._send(target, param, original)
        if similarity(base, normalize(again.text, original, original)) < STABLE:
            return []     # page changes by itself (ads, timestamps) - cannot compare reliably

        for true_p, false_p, label in BOOLEAN_PAIRS:
            true_value, false_value = original + true_p, original + false_p
            r_true = self._send(target, param, true_value)
            r_false = self._send(target, param, false_value)
            if r_true.error or r_false.error:
                continue
            n_true = normalize(r_true.text, true_value, original)
            n_false = normalize(r_false.text, false_value, original)
            if similarity(n_true, base) >= SAME and similarity(n_false, base) < DIFF:
                evidence = (f"{label}: TRUE condition gave the normal page "
                            f"(status {r_true.status}), FALSE condition changed it "
                            f"({len(base)} -> {len(n_false)} characters).")
                return [self._finding("boolean", target, param,
                                      f"{true_value}   vs   {false_value}", evidence)]
        return []

    def _time_based(self, target, param, original, baseline):
        second = self._send(target, param, original)
        base_time = statistics.median([baseline.elapsed, second.elapsed])
        delay = self.sleep_seconds

        for dbms, template in TIME_PAYLOADS:
            payload = original + template.format(d=delay)
            slow = self._send(target, param, payload)
            if slow.error or slow.elapsed < base_time + delay * 0.8:
                continue
            # Confirm: the same payload with a delay of 0 must be fast again.
            control = self._send(target, param, original + template.format(d=0))
            if control.elapsed < base_time + delay * 0.5:
                evidence = (f"Normal response {base_time:.2f}s, with sleep({delay}) "
                            f"{slow.elapsed:.2f}s, with sleep(0) {control.elapsed:.2f}s.")
                return [self._finding("time", target, param, payload, evidence, dbms)]
        return []
