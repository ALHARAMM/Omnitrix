"""Access-control + file-upload hunters.

AccessControl single-request mode detects unauthenticated access to a
protected-looking resource. True cross-account IDOR/BOLA confirmation is the
two-account Burp path (read ONE adjacent object, never enumerate).
"""
from __future__ import annotations

import re
from typing import Optional

from schemas.engagement import Severity
from engines.evidence import HTTPRequest, HTTPResponse
from hunters.base import Hunter

MARKER = "0mn1tr1xUP"
_PROTECTED_HINTS = re.compile(r"(?i)/(api|account|users?|orders?|admin|me|profile|"
                              r"settings|invoice|document|export)(/|\?|$)")


class AccessControlHunter(Hunter):
    """Sends the request with NO credentials. If a protected-looking endpoint
    still returns 200 with a substantial body, that is a broken-access-control
    candidate for cross-account confirmation."""
    slug = "access-control"
    cwe = "CWE-639"
    default_severity = Severity.HIGH

    def build_probe(self, target: str) -> HTTPRequest:
        # explicitly credential-free
        return HTTPRequest("GET", target, {"User-Agent": "omnitrix-ac/1.0"})

    def evaluate(self, request, response) -> Optional[dict]:
        looks_protected = bool(_PROTECTED_HINTS.search(request.url))
        substantial = len(response.body or "") > 200
        if looks_protected and response.status_code == 200 and substantial:
            return {"hit": True, "severity": Severity.MEDIUM,
                    "title": "Broken access control: protected resource served without auth",
                    "detail": "A protected-looking endpoint returned 200 with a "
                              "substantial body and NO credentials. Confirm with a "
                              "two-account cross-object test — read ONE adjacent "
                              "object only, never enumerate."}
        return {"hit": False}


class IDORHunter(AccessControlHunter):
    """Alias of access-control, kept so the 'idor' registry slug resolves."""
    slug = "idor"
    cwe = "CWE-639"


class UploadHunter(Hunter):
    """Posts a BENIGN marker file with a dangerous double extension and checks
    whether it is accepted/stored. Proof ceiling: benign marker only — never a
    live webshell."""
    slug = "upload"
    cwe = "CWE-434"
    default_severity = Severity.HIGH
    FILENAME = "omnitrix.php.jpg"
    CONTENT = f"OMNITRIX-BENIGN-MARKER-{MARKER} (no executable payload)"

    def build_probe(self, target: str) -> HTTPRequest:
        boundary = "----omnitrixUploadBoundary"
        body = (f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="file"; filename="{self.FILENAME}"\r\n'
                f"Content-Type: image/jpeg\r\n\r\n"
                f"{self.CONTENT}\r\n"
                f"--{boundary}--\r\n")
        return HTTPRequest("POST", target,
                           {"Content-Type": f"multipart/form-data; boundary={boundary}",
                            "User-Agent": "omnitrix-upload/1.0"},
                           body=body)

    def evaluate(self, request, response) -> Optional[dict]:
        body = response.body or ""
        accepted = (response.status_code in (200, 201)
                    and (self.FILENAME in body or MARKER in body or "upload" in body.lower()))
        if accepted:
            return {"hit": True, "severity": Severity.MEDIUM,
                    "title": "File upload: dangerous double-extension accepted",
                    "detail": f"A benign marker file named '{self.FILENAME}' was "
                              f"accepted. Confirm whether the stored path is served "
                              f"and executed — with the benign marker only."}
        return {"hit": False}
