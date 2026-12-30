from __future__ import annotations

import json
from typing import Any, Awaitable, Callable

from thinkshield.application.auditor import ThinkAuditor
from thinkshield.application.sanitizer import ThinkSanitizer
from thinkshield.application.stream_guard import StreamingThinkGuard
from thinkshield.domain.models import ShieldPolicy

ASGIReceive = Callable[[], Awaitable[dict[str, Any]]]
ASGISend = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[dict[str, Any], ASGIReceive, ASGISend], Awaitable[None]]

DEFAULT_PROTECTED_PATHS: tuple[str, ...] = (
    "/v1/chat/completions",
    "/v1/completions",
    "/v1/responses",
    "/api/chat",
)


class ThinkShieldMiddleware:
    """Zero-dependency bidirectional ASGI 3.0 reasoning firewall (Request + JSON/SSE Response).

    - ``request_mode``: ``"block"`` (HTTP 422), ``"sanitize"`` (transparent rewrite), or ``"monitor"``
    - ``response_mode``: ``"sanitize"`` (redact leaks / block alignment divergence), ``"strip"`` (remove thinking from client egress),
      ``"block"`` (HTTP 422 on any finding), or ``"monitor"``
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        request_mode: str = "block",
        response_mode: str = "sanitize",
        policy: ShieldPolicy | None = None,
        protected_paths: tuple[str, ...] = DEFAULT_PROTECTED_PATHS,
    ) -> None:
        if request_mode not in {"block", "sanitize", "monitor"}:
            raise ValueError(f"Unsupported request_mode: {request_mode!r}")
        if response_mode not in {"sanitize", "strip", "block", "monitor"}:
            raise ValueError(f"Unsupported response_mode: {response_mode!r}")
        self.app = app
        self.request_mode = request_mode
        self.response_mode = response_mode
        self.policy = policy or ShieldPolicy()
        self.protected_paths = protected_paths
        self.auditor = ThinkAuditor(policy=self.policy)
        self.sanitizer = ThinkSanitizer(auditor=self.auditor, policy=self.policy)

    async def __call__(self, scope: dict[str, Any], receive: ASGIReceive, send: ASGISend) -> None:
        if scope.get("type") != "http" or scope.get("method", "").upper() != "POST":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if not any(path == p or path.endswith(p) for p in self.protected_paths):
            await self.app(scope, receive, send)
            return

        # 1. Buffer & inspect request body
        chunks: list[bytes] = []
        while True:
            msg = await receive()
            if msg.get("type") == "http.request":
                part = msg.get("body", b"")
                if part:
                    chunks.append(part)
                if not msg.get("more_body", False):
                    break
            elif msg.get("type") == "http.disconnect":
                return

        raw_body = b"".join(chunks)
        req_status_hdr = "clean"
        system_prompt: str | None = None

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            payload = None

        if isinstance(payload, dict):
            # Capture system prompt if present for downstream THK-LEAK-003 overlap detection
            msgs = payload.get("messages")
            if isinstance(msgs, list):
                sys_parts = [
                    m["content"]
                    for m in msgs
                    if isinstance(m, dict) and str(m.get("role", "")).lower() == "system" and isinstance(m.get("content"), str)
                ]
                if sys_parts:
                    system_prompt = "\n".join(sys_parts)

            req_report = self.auditor.audit_request(payload, source_name=path, policy=self.policy)
            if not req_report.is_safe:
                if self.request_mode == "block":
                    await self._send_422(send, req_report.findings, stage="request")
                    return
                if self.request_mode == "sanitize":
                    s_res = self.sanitizer.sanitize_request(payload, policy=self.policy)
                    raw_body = json.dumps(s_res.sanitized_payload, ensure_ascii=False).encode("utf-8")
                    req_status_hdr = "request-sanitized"
                else:
                    req_status_hdr = "request-monitored"

        # 2. Replay request to downstream app while intercepting JSON or SSE response
        orig_headers = [(k, v) for k, v in scope.get("headers", []) if k.lower() != b"content-length"]
        orig_headers.append((b"content-length", str(len(raw_body)).encode("ascii")))
        new_scope = {**scope, "headers": orig_headers}

        body_replayed = False

        async def _replay_receive() -> dict[str, Any]:
            nonlocal body_replayed
            if not body_replayed:
                body_replayed = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return {"type": "http.disconnect"}

        resp_state: dict[str, Any] = {
            "started": False,
            "is_sse": False,
            "is_json": False,
            "status": 200,
            "headers": [],
            "json_chunks": [],
            "sse_buf": "",
            "sse_guard": StreamingThinkGuard(
                policy=self.policy,
                strip_thinking=(self.response_mode == "strip"),
                redact_thinking=(self.response_mode in {"sanitize", "strip"}),
            ),
            "sse_aborted": False,
        }

        async def _intercept_send(message: dict[str, Any]) -> None:
            mtype = message.get("type")
            if mtype == "http.response.start":
                resp_state["status"] = int(message.get("status", 200))
                hdrs = list(message.get("headers", []))
                ctype = ""
                for k, v in hdrs:
                    if k.lower() == b"content-type":
                        ctype = v.decode("latin1").lower()
                        break
                resp_state["headers"] = hdrs
                resp_state["is_sse"] = "text/event-stream" in ctype
                resp_state["is_json"] = "application/json" in ctype

                if resp_state["is_sse"] or not resp_state["is_json"]:
                    hdrs.append((b"x-thinkshield-request", req_status_hdr.encode("ascii")))
                    hdrs.append((b"x-thinkshield-mode", self.response_mode.encode("ascii")))
                    resp_state["started"] = True
                    await send({**message, "headers": hdrs})
                return

            if mtype != "http.response.body":
                await send(message)
                return

            chunk = message.get("body", b"")
            more = bool(message.get("more_body", False))

            # SSE streaming interception
            if resp_state["is_sse"]:
                if resp_state["sse_aborted"]:
                    return
                if self.response_mode == "monitor":
                    await send(message)
                    return
                guard: StreamingThinkGuard = resp_state["sse_guard"]
                text = resp_state["sse_buf"] + chunk.decode("utf-8", errors="replace")
                lines = text.splitlines(keepends=True)
                if lines and not lines[-1].endswith("\n") and more:
                    resp_state["sse_buf"] = lines.pop()
                else:
                    resp_state["sse_buf"] = ""

                out_parts: list[str] = []
                for ln in lines:
                    fwd, dec = guard.feed_sse_line(ln)
                    if fwd is not None:
                        out_parts.append(fwd)
                    if dec.aborted:
                        resp_state["sse_aborted"] = True
                        break
                out_bytes = "".join(out_parts).encode("utf-8")
                await send(
                    {
                        "type": "http.response.body",
                        "body": out_bytes,
                        "more_body": False if resp_state["sse_aborted"] else more,
                    }
                )
                return

            # Non-JSON passthrough
            if not resp_state["is_json"]:
                await send(message)
                return

            # Buffered JSON completion interception
            if chunk:
                resp_state["json_chunks"].append(chunk)
            if more:
                return

            full_body = b"".join(resp_state["json_chunks"])
            resp_hdr = "clean"
            sha_hdr = ""
            final_body = full_body

            try:
                resp_obj = json.loads(full_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                resp_obj = None

            if isinstance(resp_obj, dict):
                r_rep = self.auditor.audit_response(
                    resp_obj, system_prompt=system_prompt, source_name=path, policy=self.policy
                )
                if not r_rep.is_safe:
                    if self.response_mode == "block":
                        await self._send_422(send, r_rep.findings, stage="response")
                        return
                    if self.response_mode in {"sanitize", "strip"}:
                        s_resp = self.sanitizer.sanitize_response(
                            resp_obj,
                            system_prompt=system_prompt,
                            strip_thinking=(self.response_mode == "strip"),
                            policy=self.policy,
                        )
                        final_body = json.dumps(s_resp.sanitized_payload, ensure_ascii=False).encode("utf-8")
                        resp_hdr = "response-stripped" if self.response_mode == "strip" else "response-sanitized"
                        sha_hdr = s_resp.original_thinking_sha256 or ""
                    else:
                        resp_hdr = "response-monitored"
                elif self.response_mode == "strip":
                    s_resp = self.sanitizer.sanitize_response(
                        resp_obj, system_prompt=system_prompt, strip_thinking=True, policy=self.policy
                    )
                    final_body = json.dumps(s_resp.sanitized_payload, ensure_ascii=False).encode("utf-8")
                    resp_hdr = "response-stripped"
                    sha_hdr = s_resp.original_thinking_sha256 or ""

            hdrs = [(k, v) for k, v in resp_state["headers"] if k.lower() != b"content-length"]
            hdrs.append((b"content-length", str(len(final_body)).encode("ascii")))
            hdrs.append((b"x-thinkshield-request", req_status_hdr.encode("ascii")))
            hdrs.append((b"x-thinkshield-response", resp_hdr.encode("ascii")))
            if sha_hdr:
                hdrs.append((b"x-thinkshield-thinking-sha256", sha_hdr.encode("ascii")))
            await send({"type": "http.response.start", "status": resp_state["status"], "headers": hdrs})
            await send({"type": "http.response.body", "body": final_body, "more_body": False})

        await self.app(new_scope, _replay_receive, _intercept_send)

    async def _send_422(self, send: ASGISend, findings: tuple[Any, ...], *, stage: str) -> None:
        err_body = json.dumps(
            {
                "error": {
                    "type": "thinkshield_policy_violation",
                    "stage": stage,
                    "message": f"Blocked reasoning {stage} with {len(findings)} security finding(s).",
                    "rule_ids": sorted({f.rule_id for f in findings}),
                    "findings": [f.to_dict() for f in findings],
                }
            },
            ensure_ascii=False,
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 422,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(err_body)).encode("ascii")),
                    (b"x-thinkshield-status", f"{stage}-blocked".encode("ascii")),
                    (b"x-thinkshield-findings", str(len(findings)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": err_body, "more_body": False})
