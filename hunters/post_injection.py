"""Extended hunters covering surfaces the GET-param swarm misses.

The Hacker101 Micro-CMS CTF proved the gap: all flags lived in POST form
bodies, path-segment object references, and path-segment SQL — none in query
strings. These hunters close that gap. They follow the same
gate -> probe -> evaluate -> CANDIDATE contract and never exceed proof.

They are standalone (not in the 22-class registry) and are bound separately in
`ctf.hunters`, so the core web-vuln tier's contract is unchanged.
"""
from __future__ import annotations

import re
from typing import Optional

from schemas.engagement import Severity
from engines.evidence import HTTPRequest, HTTPResponse
from hunters.base import Hunter

MARKER = "0mn1tr1xP0ST"


class PostBodyXSSHunter(Hunter):
    """Sends an XSS vector in a POST form field (e.g. title/body) and checks
    whether it is reflected UN-escaped in the rendered response. Proof ceiling:
    reflection confirmation only (benign marker)."""
    slug = "xss-post"
    cwe = "CWE-79"
    default_severity = Severity.MEDIUM
    FIELDS = ("title", "body", "name", "comment", "content", "message")
    PAYLOAD = f'"{MARKER}<{MARKER}>'

    def build_probe(self, target: str) -> HTTPRequest:
        from urllib.parse import urlencode
        data = {f: self.PAYLOAD for f in self.FIELDS}
        return HTTPRequest("POST", target,
                           {"Content-Type": "application/x-www-form-urlencoded",
                            "User-Agent": "omnitrix-xsspost/1.0"},
                           body=urlencode(data))

    def evaluate(self, request, response) -> Optional[dict]:
        if f"<{MARKER}>" in (response.body or ""):
            return {"hit": True, "severity": Severity.MEDIUM,
                    "title": "Stored/reflected XSS via POST body field",
                    "detail": f"A POST field value was reflected un-encoded "
                              f"(marker '<{MARKER}>'). Confirm execution with "
                              f"alert(document.domain) in your own session."}
        return {"hit": False}


class PostBodySSTIHunter(Hunter):
    """Template-injection probe through POST fields (arithmetic marker)."""
    slug = "ssti-post"
    cwe = "CWE-1336"
    default_severity = Severity.HIGH
    FIELDS = ("name", "title", "template", "body", "content")
    PAYLOADS = ("{{7331*7}}", "${7331*7}", "#{7331*7}")
    EXPECT = "51317"

    def build_probe(self, target: str) -> HTTPRequest:
        from urllib.parse import urlencode
        data = {f: self.PAYLOADS[0] for f in self.FIELDS}
        return HTTPRequest("POST", target,
                           {"Content-Type": "application/x-www-form-urlencoded",
                            "User-Agent": "omnitrix-sstipost/1.0"},
                           body=urlencode(data))

    def evaluate(self, request, response) -> Optional[dict]:
        if self.EXPECT in (response.body or "") and self.PAYLOADS[0] not in response.body:
            return {"hit": True, "severity": Severity.HIGH,
                    "title": "SSTI via POST body field",
                    "detail": f"Injected '{self.PAYLOADS[0]}' through a POST field "
                              f"and the product '{self.EXPECT}' was evaluated."}
        return {"hit": False}


class PathSQLiHunter(Hunter):
    """Injects a quote into a path SEGMENT (e.g. /page/edit/1') rather than a
    query param, and looks for a SQL error signature. Proof ceiling: error /
    boolean-diff only."""
    slug = "sqli-path"
    cwe = "CWE-89"
    default_severity = Severity.HIGH
    _SQL_ERR = re.compile(
        r"(?i)(SQL syntax|mysql_fetch|ORA-\d{5}|SQLSTATE|PostgreSQL.*ERROR|"
        r"unclosed quotation|sqlite3\.|near \".*\": syntax error|OperationalError)")

    def build_probe(self, target: str) -> HTTPRequest:
        # append a URL-encoded quote to the final path segment
        sep = "" if target.endswith("/") else ""
        return HTTPRequest("GET", target + "%27" + sep,
                           {"User-Agent": "omnitrix-sqlipath/1.0"})

    def evaluate(self, request, response) -> Optional[dict]:
        m = self._SQL_ERR.search(response.body or "")
        if m or response.status_code == 500:
            return {"hit": True, "severity": Severity.HIGH,
                    "title": "SQL injection in a URL path segment",
                    "detail": f"A quote in the path id "
                              + (f"surfaced a SQL error ('{m.group(0)[:40]}'). "
                                 if m else "triggered a 500. ")
                              + "Confirm with boolean-diff; never dump tables."}
        return {"hit": False}
