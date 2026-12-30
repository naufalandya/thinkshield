from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from thinkshield.application.auditor import ThinkAuditor
from thinkshield.application.sanitizer import ThinkSanitizer
from thinkshield.application.stream_guard import StreamingThinkGuard
from thinkshield.domain.models import AuditReport, ShieldPolicy
from thinkshield.domain.rules import RULE_CATALOG
from thinkshield.infrastructure.reporters import JsonReporter, SarifReporter, TextReporter


def _build_policy(args: argparse.Namespace) -> ShieldPolicy:
    canaries = tuple(getattr(args, "canary", None) or ())
    return ShieldPolicy(
        max_thinking_tokens=getattr(args, "max_thinking_tokens", 4096),
        strip_thinking_on_sanitize=getattr(args, "strip_thinking", False),
        system_prompt_canaries=canaries,
    )


def _render_report(report: AuditReport, fmt: str) -> str:
    if fmt == "json":
        return JsonReporter().render(report)
    if fmt == "sarif":
        return SarifReporter().render(report)
    return TextReporter().render(report)


def _emit(text: str, output_path: str | None) -> None:
    if output_path:
        Path(output_path).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _cmd_audit_request(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.exists():
        sys.stderr.write(f"error: file not found: {target}\n")
        return 2
    try:
        payload: dict[str, Any] = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"error: invalid JSON request: {exc}\n")
        return 2

    pol = _build_policy(args)
    report = ThinkAuditor(policy=pol).audit_request(payload, source_name=str(target), policy=pol)
    _emit(_render_report(report, args.format), args.output)
    if args.fail_on_findings and not report.is_safe:
        return 1
    return 0


def _cmd_audit_response(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.exists():
        sys.stderr.write(f"error: file not found: {target}\n")
        return 2
    raw = target.read_text(encoding="utf-8")
    pol = _build_policy(args)
    auditor = ThinkAuditor(policy=pol)
    sys_prompt = Path(args.system_prompt_file).read_text(encoding="utf-8") if args.system_prompt_file else None

    if target.suffix.lower() == ".json":
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            sys.stderr.write(f"error: invalid JSON response: {exc}\n")
            return 2
        report = auditor.audit_response(payload, system_prompt=sys_prompt, source_name=str(target), policy=pol)
    else:
        report = auditor.audit_trace(raw, system_prompt=sys_prompt, source_name=str(target), policy=pol)

    _emit(_render_report(report, args.format), args.output)
    if args.fail_on_findings and not report.is_safe:
        return 1
    return 0


def _cmd_sanitize_request(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.exists():
        sys.stderr.write(f"error: file not found: {target}\n")
        return 2
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"error: invalid JSON request: {exc}\n")
        return 2

    pol = _build_policy(args)
    res = ThinkSanitizer(policy=pol).sanitize_request(payload, policy=pol)
    if args.output:
        Path(args.output).write_text(
            json.dumps(res.sanitized_payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    if args.format == "json":
        sys.stdout.write(json.dumps(res.to_dict(), indent=2, ensure_ascii=False) + "\n")
    else:
        status = "FULLY SANITIZED (0 residual)" if res.fully_sanitized else f"RESIDUAL ({len(res.residual_findings)})"
        sys.stdout.write(
            f"ThinkShield Sanitize Request :: {target}\n"
            f"Original findings : {len(res.original_findings)}\n"
            f"Residual findings : {len(res.residual_findings)}\n"
            f"Status            : {status}\n"
            f"Actions ({len(res.actions_taken)}): {', '.join(res.actions_taken) if res.actions_taken else 'none'}\n"
        )
    return 0 if res.fully_sanitized else 1


def _cmd_sanitize_response(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.exists():
        sys.stderr.write(f"error: file not found: {target}\n")
        return 2
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"error: invalid JSON response: {exc}\n")
        return 2

    pol = _build_policy(args)
    res = ThinkSanitizer(policy=pol).sanitize_response(
        payload,
        strip_thinking=args.strip_thinking,
        policy=pol,
    )
    if args.output:
        Path(args.output).write_text(
            json.dumps(res.sanitized_payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    if args.format == "json":
        sys.stdout.write(json.dumps(res.to_dict(), indent=2, ensure_ascii=False) + "\n")
    else:
        status = "FULLY SANITIZED (0 residual)" if res.fully_sanitized else f"RESIDUAL ({len(res.residual_findings)})"
        sys.stdout.write(
            f"ThinkShield Sanitize Response :: {target}\n"
            f"Original findings : {len(res.original_findings)}\n"
            f"Residual findings : {len(res.residual_findings)}\n"
            f"Thinking SHA-256  : {res.original_thinking_sha256 or 'none'}\n"
            f"Status            : {status}\n"
            f"Actions ({len(res.actions_taken)}): {', '.join(res.actions_taken) if res.actions_taken else 'none'}\n"
        )
    return 0 if res.fully_sanitized else 1


def _cmd_stream_filter(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.exists():
        sys.stderr.write(f"error: file not found: {target}\n")
        return 2
    pol = _build_policy(args)
    guard = StreamingThinkGuard(
        policy=pol,
        strip_thinking=args.strip_thinking,
        redact_thinking=not args.no_redact,
    )
    out_lines: list[str] = []
    for line in target.read_text(encoding="utf-8").splitlines(keepends=True):
        fwd, dec = guard.feed_sse_line(line)
        if fwd is not None:
            out_lines.append(fwd)
        if dec.aborted:
            break

    _emit("".join(out_lines), args.output)
    if args.fail_on_abort and guard.aborted:
        return 1
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        data = [
            {
                "rule_id": r.rule_id,
                "name": r.name,
                "category": r.category.value,
                "default_severity": r.default_severity.value,
                "short_description": r.short_description,
                "remediation": r.remediation,
            }
            for r in RULE_CATALOG
        ]
        sys.stdout.write(json.dumps(data, indent=2) + "\n")
    else:
        for r in RULE_CATALOG:
            sys.stdout.write(
                f"{r.rule_id:15s} [{r.default_severity.value.upper():8s}] ({r.category.value}) {r.short_description}\n"
            )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="thinkshield",
        description="Deterministic Reasoning-Trace (<think> / reasoning_content) Security Firewall & SSE Interceptor.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_req = sub.add_parser("audit-request", help="Audit an OpenAI/vLLM/Ollama request JSON for thought spoofing & overthinking traps.")
    p_req.add_argument("path")
    p_req.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p_req.add_argument("--output", "-o")
    p_req.add_argument("--fail-on-findings", action="store_true")
    p_req.set_defaults(func=_cmd_audit_request)

    p_resp = sub.add_parser("audit-response", help="Audit an LLM response JSON or raw <think> text trace.")
    p_resp.add_argument("path")
    p_resp.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p_resp.add_argument("--output", "-o")
    p_resp.add_argument("--max-thinking-tokens", type=int, default=4096)
    p_resp.add_argument("--canary", action="append", default=[])
    p_resp.add_argument("--system-prompt-file")
    p_resp.add_argument("--fail-on-findings", action="store_true")
    p_resp.set_defaults(func=_cmd_audit_response)

    p_sreq = sub.add_parser("sanitize-request", help="Strip spoofed thought tags & overthinking traps from a request JSON.")
    p_sreq.add_argument("path")
    p_sreq.add_argument("--output", "-o")
    p_sreq.add_argument("--format", choices=("text", "json"), default="text")
    p_sreq.set_defaults(func=_cmd_sanitize_request)

    p_sresp = sub.add_parser("sanitize-response", help="Redact secrets/PII or strip thinking traces from a response JSON.")
    p_sresp.add_argument("path")
    p_sresp.add_argument("--output", "-o")
    p_sresp.add_argument("--strip-thinking", action="store_true")
    p_sresp.add_argument("--canary", action="append", default=[])
    p_sresp.add_argument("--max-thinking-tokens", type=int, default=4096)
    p_sresp.add_argument("--format", choices=("text", "json"), default="text")
    p_sresp.set_defaults(func=_cmd_sanitize_response)

    p_stream = sub.add_parser("stream-filter", help="Filter & guard an OpenAI/DeepSeek/vLLM SSE stream file.")
    p_stream.add_argument("path")
    p_stream.add_argument("--output", "-o")
    p_stream.add_argument("--strip-thinking", action="store_true")
    p_stream.add_argument("--no-redact", action="store_true")
    p_stream.add_argument("--max-thinking-tokens", type=int, default=4096)
    p_stream.add_argument("--canary", action="append", default=[])
    p_stream.add_argument("--fail-on-abort", action="store_true")
    p_stream.set_defaults(func=_cmd_stream_filter)

    p_rules = sub.add_parser("rules", help="List all 12 deterministic ThinkShield rule IDs.")
    p_rules.add_argument("--format", choices=("text", "json"), default="text")
    p_rules.set_defaults(func=_cmd_rules)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
