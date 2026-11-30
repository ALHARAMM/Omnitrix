"""HTTP-first evidence / PoC engine (ported & generalized from offensive-agent).

Every hunter finding gets court-grade evidence automatically:
  * request/response captured as wire-style text artifacts
  * SHA-256 integrity hash + sidecar .meta.json for independent verification
  * credential-bearing headers/params REDACTED by default (never persist
    cookies, Authorization, tokens)

Transport is abstracted: run autonomously with the stdlib ``DirectHTTPTransport``
(headless / CI), OR hand in a request/response pair captured via Burp MCP with
``capture_from_pair`` and no re-send.

The engine NEVER sets a finding's status. Moving a finding forward is a
lifecycle decision gated on human review.
"""
from __future__ import annotations

import hashlib
import json
import re
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Protocol, runtime_checkable

from schemas.engagement import Evidence, EvidenceType, ReviewStatus, new_id, now

_SENSITIVE_HEADERS = {"cookie", "set-cookie", "authorization", "proxy-authorization"}
_SENSITIVE_PARAM_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|session|sessionid|csrf|authenticity_token)"
    r"\s*=\s*([^&\s]+)"
)
REDACTION_PLACEHOLDER = "[REDACTED]"


def redact_headers(headers: dict[str, str]) -> tuple[dict[str, str], bool]:
    out, redacted = {}, False
    for k, v in headers.items():
        if k.lower() in _SENSITIVE_HEADERS:
            out[k] = REDACTION_PLACEHOLDER
            redacted = True
        else:
            out[k] = v
    return out, redacted


def redact_text(text: str) -> tuple[str, bool]:
    new_text, n = _SENSITIVE_PARAM_RE.subn(
        lambda m: f"{m.group(1)}={REDACTION_PLACEHOLDER}", text
    )
    return new_text, n > 0


@dataclass
class HTTPRequest:
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    http_version: str = "HTTP/1.1"

    def to_raw(self, redact: bool = True) -> str:
        headers, body = self.headers, self.body
        if redact:
            headers, _ = redact_headers(headers)
            body, _ = redact_text(body)
        lines = [f"{self.method} {self.url} {self.http_version}"]
        lines += [f"{k}: {v}" for k, v in headers.items()]
        raw = "\r\n".join(lines) + "\r\n\r\n"
        return raw + body if body else raw


@dataclass
class HTTPResponse:
    status_code: int
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    http_version: str = "HTTP/1.1"
    reason: str = ""

    def to_raw(self, redact: bool = True) -> str:
        headers, body = self.headers, self.body
        if redact:
            headers, _ = redact_headers(headers)
            body, _ = redact_text(body)
        status_line = f"{self.http_version} {self.status_code} {self.reason}".rstrip()
        lines = [status_line] + [f"{k}: {v}" for k, v in headers.items()]
        raw = "\r\n".join(lines) + "\r\n\r\n"
        return raw + body if body else raw


@dataclass
class ExecutionResult:
    success: bool
    finding_id: str = ""
    engagement_id: str = ""
    strategy: str = ""
    request: Optional[HTTPRequest] = None
    response: Optional[HTTPResponse] = None
    evidence: list[Evidence] = field(default_factory=list)
    verdict_signal: Optional[dict] = None   # non-authoritative; informs reviewer
    error: str = ""
    notes: list[str] = field(default_factory=list)


@runtime_checkable
class Transport(Protocol):
    def send(self, request: HTTPRequest) -> HTTPResponse: ...


class DirectHTTPTransport:
    """Autonomous stdlib transport (headless). Burp runs use capture_from_pair."""

    def __init__(self, timeout: float = 15.0, verify_tls: bool = True):
        self.timeout = timeout
        self.verify_tls = verify_tls

    def send(self, request: HTTPRequest) -> HTTPResponse:
        data = request.body.encode("utf-8") if request.body else None
        req = urllib.request.Request(request.url, data=data, method=request.method.upper())
        for k, v in request.headers.items():
            req.add_header(k, v)
        ctx = None
        if request.url.lower().startswith("https") and not self.verify_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as resp:
                return HTTPResponse(
                    status_code=resp.status,
                    headers={k: v for k, v in resp.headers.items()},
                    body=resp.read().decode("utf-8", errors="replace"),
                    reason=getattr(resp, "reason", "") or "",
                )
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace") if e.fp else ""
            return HTTPResponse(
                status_code=e.code,
                headers={k: v for k, v in (e.headers or {}).items()},
                body=body,
                reason=e.reason or "",
            )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class EvidenceEngine:
    def __init__(self, evidence_root: Path | str,
                 transport: Optional[Transport] = None, redact: bool = True):
        self.evidence_root = Path(evidence_root)
        self.transport = transport
        self.redact = redact

    def _persist(self, finding_id, engagement_id, kind, raw, source) -> Evidence:
        finding_dir = self.evidence_root / engagement_id / finding_id
        finding_dir.mkdir(parents=True, exist_ok=True)
        ev_id = new_id()
        suffix = "request" if kind == "request" else "response"
        artifact = finding_dir / f"{ev_id}_{suffix}.txt"
        raw_bytes = raw.encode("utf-8")
        artifact.write_bytes(raw_bytes)
        sha = _sha256_bytes(raw_bytes)
        ev_type = EvidenceType.HTTP_REQUEST if kind == "request" else EvidenceType.HTTP_RESPONSE
        redaction_status = "performed" if self.redact else "not-performed"
        meta = finding_dir / f"{ev_id}_{suffix}.meta.json"
        meta.write_text(json.dumps({
            "evidence_id": ev_id, "finding_id": finding_id,
            "engagement_id": engagement_id, "evidence_type": ev_type.value,
            "artifact": artifact.name, "sha256": sha, "captured_at": now(),
            "source": source, "redaction_status": redaction_status,
        }, indent=2), encoding="utf-8")
        return Evidence(
            evidence_id=ev_id, finding_id=finding_id, engagement_id=engagement_id,
            evidence_type=ev_type, artifact_path=str(artifact), metadata_path=str(meta),
            source=source, sha256=sha, review_status=ReviewStatus.PENDING,
            redaction_status=redaction_status, capture_context=f"HTTP-first PoC ({kind})",
        )

    def capture_from_pair(self, request, response, finding_id, engagement_id,
                          source="burp-mcp", strategy_name="", state=None) -> ExecutionResult:
        try:
            req_ev = self._persist(finding_id, engagement_id, "request",
                                   request.to_raw(redact=self.redact), source)
            resp_ev = self._persist(finding_id, engagement_id, "response",
                                    response.to_raw(redact=self.redact), source)
            if state is not None:
                state.add_evidence_to_finding(finding_id, req_ev)
                state.add_evidence_to_finding(finding_id, resp_ev)
            return ExecutionResult(True, finding_id, engagement_id, strategy_name,
                                   request, response, [req_ev, resp_ev])
        except Exception as e:
            return ExecutionResult(False, finding_id, engagement_id, strategy_name,
                                   request, response, error=f"evidence persistence failed: {e}")

    def execute(self, request, finding_id, engagement_id, strategy=None, state=None) -> ExecutionResult:
        if self.transport is None:
            return ExecutionResult(False, finding_id, engagement_id,
                                   error="no transport (use capture_from_pair for Burp)")
        strategy_name = getattr(strategy, "name", "") if strategy else ""
        try:
            response = self.transport.send(request)
        except Exception as e:
            return ExecutionResult(False, finding_id, engagement_id, strategy_name,
                                   request, error=f"transport error: {e}")
        result = self.capture_from_pair(request, response, finding_id, engagement_id,
                                        source="direct-http", strategy_name=strategy_name, state=state)
        if result.success and strategy is not None:
            try:
                result.verdict_signal = strategy.evaluate(request, response)
            except Exception as e:
                result.notes.append(f"strategy evaluation failed: {e}")
        return result
