"""JSON-body injection hunters.

Most APIs accept `application/json`, not form-encoded bodies — the previous
hunters mostly tested query/form inputs, missing the real API injection surface.
These POST a JSON body with the payload placed in every common field name and
detect per class. Benign detection payloads only, within the proof ceiling.

Standalone (bound in hunters.extra_bindings); dispatched by the engine on write /
API endpoints.
"""
from __future__ import annotations

import json
import re
from typing import Optional

from schemas.engagement import Severity
from engines.evidence import HTTPRequest, HTTPResponse
from hunters.base import Hunter

MARKER = "0mn1tr1xJSON"
_FIELDS = ("username", "name", "id", "q", "search", "email", "title",
           "data", "value", "query", "filter", "user", "password")


def _json_post(url: str, body: dict, ua: str) -> HTTPRequest:
    return HTTPRequest("POST", url,
                       {"Content-Type": "application/json", "User-Agent": ua},
                       body=json.dumps(body))


class JsonSQLiHunter(Hunter):
    slug = "json-sqli"
    cwe = "CWE-89"
    default_severity = Severity.HIGH
    _ERR = re.compile(r"(?i)(SQL syntax|mysql_fetch|ORA-\d{5}|SQLSTATE|"
                      r"PostgreSQL.*ERROR|unclosed quotation|sqlite3\.|OperationalError)")

    def build_probe(self, target: str) -> HTTPRequest:
        return _json_post(target, {f: "x'\"" for f in _FIELDS}, "omnitrix-jsonsqli/1.0")

    def evaluate(self, request, response) -> Optional[dict]:
        m = self._ERR.search(response.body or "")
        if m:
            return {"hit": True, "severity": Severity.HIGH,
                    "title": "SQL injection via JSON body field",
                    "detail": f"A JSON field value triggered a SQL error "
                              f"('{m.group(0)[:30]}'). Confirm with boolean-diff."}
        return {"hit": False}


class JsonNoSQLiHunter(Hunter):
    slug = "json-nosqli"
    cwe = "CWE-943"
    default_severity = Severity.HIGH
    _ERR = re.compile(r"(?i)(MongoError|CastError|BSONError|E11000|Cannot read propert)")

    def build_probe(self, target: str) -> HTTPRequest:
        # operator injection: each field becomes {"$ne": null}
        return _json_post(target, {f: {"$ne": None} for f in _FIELDS},
                          "omnitrix-jsonnosqli/1.0")

    def evaluate(self, request, response) -> Optional[dict]:
        body = response.body or ""
        if self._ERR.search(body) or (response.status_code == 500 and not body.strip()):
            return {"hit": True, "severity": Severity.HIGH,
                    "title": "NoSQL injection via JSON operator ($ne)",
                    "detail": "A JSON operator object caused a Mongo error / 500 — "
                              "type confusion. Confirm an auth bypass with "
                              '{"$ne":null}; never dump the collection.'}
        return {"hit": False}


class JsonSSTIHunter(Hunter):
    slug = "json-ssti"
    cwe = "CWE-1336"
    default_severity = Severity.HIGH
    EXPECT = "51317"

    def build_probe(self, target: str) -> HTTPRequest:
        return _json_post(target, {f: "{{7331*7}}" for f in _FIELDS},
                          "omnitrix-jsonssti/1.0")

    def evaluate(self, request, response) -> Optional[dict]:
        if self.EXPECT in (response.body or "") and "{{7331*7}}" not in response.body:
            return {"hit": True, "severity": Severity.HIGH,
                    "title": "SSTI via JSON body field",
                    "detail": "A JSON field was evaluated server-side "
                              f"(7331*7 -> {self.EXPECT})."}
        return {"hit": False}


class JsonMassAssignHunter(Hunter):
    slug = "json-mass-assign"
    cwe = "CWE-915"
    default_severity = Severity.HIGH
    PRIV = {"role": "admin", "is_admin": True, "isAdmin": True,
            "admin": True, "is_staff": True, "privilege": "admin"}

    def build_probe(self, target: str) -> HTTPRequest:
        return _json_post(target, {"name": MARKER, **self.PRIV},
                          "omnitrix-jsonmass/1.0")

    def evaluate(self, request, response) -> Optional[dict]:
        body = (response.body or "").lower().replace(" ", "")
        if 200 <= response.status_code < 300 and (
                '"role":"admin"' in body or '"is_admin":true' in body
                or '"isadmin":true' in body or '"admin":true' in body):
            return {"hit": True, "severity": Severity.HIGH,
                    "title": "Mass assignment via JSON body (privileged field accepted)",
                    "detail": "A privileged JSON field (role/is_admin) was reflected as "
                              "set. Confirm the privilege actually takes effect."}
        return {"hit": False}
