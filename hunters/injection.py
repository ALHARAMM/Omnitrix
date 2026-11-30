"""Injection hunters: SQLi (error-based) and XXE (error/precondition).

Scaffold detection is error-signature + precondition based (safe, single
request). Blind/time-based and OOB confirmation are the Burp path — SQLiHunter
exposes a blind plan via requires_multistep sibling notes.
Proof ceilings: SQLi → boolean-diff/version read only; XXE → OOB or
/etc/hostname only.
"""
from __future__ import annotations

import re
from typing import Optional
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse

from schemas.engagement import Severity
from engines.evidence import HTTPRequest, HTTPResponse
from hunters.base import Hunter

_SQL_ERRORS = re.compile(
    r"(?i)(SQL syntax|mysql_fetch|ORA-\d{5}|SQLSTATE|PostgreSQL.*ERROR|"
    r"unclosed quotation mark|quoted string not properly terminated|"
    r"SQLiteException|Microsoft OLE DB Provider for SQL Server)"
)


def _append_to_first_param(url: str, suffix: str) -> str:
    parts = urlparse(url)
    q = parse_qsl(parts.query)
    if q:
        k, v = q[0]
        q[0] = (k, v + suffix)
    else:
        q = [("id", "1" + suffix)]
    return urlunparse(parts._replace(query=urlencode(q)))


class SQLiHunter(Hunter):
    slug = "sqli"
    cwe = "CWE-89"
    default_severity = Severity.HIGH

    def build_probe(self, target: str) -> HTTPRequest:
        return HTTPRequest("GET", _append_to_first_param(target, "'"),
                           {"User-Agent": "omnitrix-sqli/1.0"})

    def evaluate(self, request, response) -> Optional[dict]:
        m = _SQL_ERRORS.search(response.body or "")
        if m:
            return {"hit": True, "severity": Severity.HIGH,
                    "title": "SQL injection: database error triggered by a single quote",
                    "detail": f"Injecting a quote surfaced a SQL error signature "
                              f"('{m.group(0)[:40]}'). Confirm with a boolean-diff "
                              f"or version() read — never dump tables."}
        return {"hit": False}


class XXEHunter(Hunter):
    """Posts a benign (no external entity) XML and watches for XML-parser error
    disclosure / DOCTYPE acceptance — the precondition for XXE. OOB/file-read
    confirmation is the Burp-Collaborator path."""
    slug = "xxe"
    cwe = "CWE-611"
    default_severity = Severity.HIGH
    PROBE_XML = '<?xml version="1.0"?><omnitrix>ping</omnitrix>'
    _XML_ERR = re.compile(r"(?i)(DOCTYPE is disallowed|XMLSyntaxError|"
                          r"SAXParseException|xmlParseEntityRef|external entity)")

    def build_probe(self, target: str) -> HTTPRequest:
        return HTTPRequest("POST", target,
                           {"Content-Type": "application/xml",
                            "User-Agent": "omnitrix-xxe/1.0"},
                           body=self.PROBE_XML)

    def evaluate(self, request, response) -> Optional[dict]:
        body = response.body or ""
        reflects_xml = "omnitrix" in body and "ping" in body
        err = self._XML_ERR.search(body)
        if err or reflects_xml:
            sev = Severity.MEDIUM if reflects_xml and not err else Severity.HIGH
            return {"hit": True, "severity": sev,
                    "title": "XXE precondition: endpoint parses attacker XML",
                    "detail": "The endpoint processes attacker-supplied XML "
                              + ("(input reflected). " if reflects_xml else
                                 f"(parser error: {err.group(0)[:30]}). ")
                              + "Confirm via OOB callback or /etc/hostname only."}
        return {"hit": False}
