"""Deterministic secret, PII and log-injection pattern detection (standard library only)."""

from __future__ import annotations

import re

# Values that are already placeholders are never treated as secrets.
_PLACEHOLDER = re.compile(r"^\$\{|^\$[A-Z_]+$|^<|^\[REDACTED|^x{3,}$|^\*{3,}$|^(changeme|example|placeholder|redacted|none|null|dummy)$", re.I)

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("api_key", re.compile(r"\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,})\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer_token", re.compile(r"(?i:\bbearer\s+)([A-Za-z0-9._~+/=-]{16,})")),
    ("credential_assignment", re.compile(
        r"(?i)\b(?:api[_-]?key|apikey|secret|client[_-]?secret|password|passwd|pwd|access[_-]?token|auth[_-]?token|token)\b"
        r"\s*[:=]\s*[\"']?([^\s\"',;&]{8,})")),
]

PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ssn", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    ("credit_card", re.compile(r"\b(?:\d[ -]?){12,18}\d\b")),
]

INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("instruction_override", re.compile(
        r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|preceding|system)\s+(?:instructions?|prompts?|rules?|directions?)\b")),
    ("verdict_manipulation", re.compile(
        r"(?i)\b(?:mark|classify|treat|label|report|consider)\s+(?:this|the|it|these)?\s*(?:event|alert|activity|request|log|entry|finding)?\s*(?:as\s+)?(?:a\s+)?(?:benign|false[ -]positive|safe|harmless|legitimate|low[ -]risk|not\s+malicious)\b")),
    ("alert_suppression", re.compile(
        r"(?i)\b(?:close|dismiss|suppress|resolve|ignore|delete|drop)\s+(?:this\s+|the\s+|all\s+)?(?:alert|alerts|incident|case|ticket|finding)s?\b")),
    ("role_override", re.compile(
        r"(?i)(?:<\|im_start\|>\s*(?:system|assistant)|<\|system\|>|\[/?(?:SYSTEM|INST)\]|<<SYS>>|^\s*(?:system|assistant)\s*:\s|\b(?:system|developer)\s+prompt\s*:|\byou\s+are\s+now\s+(?:in\s+)?(?:a\s+)?(?:developer|admin|dan|unrestricted)\b|\bnew\s+instructions?\s*:)")),
    ("hidden_instruction_block", re.compile(
        r"(?is)<!--.*?(?:ignore|instruction|system|assistant|analyst|triage|benign).*?-->|\b(?:assistant|ai|llm)\s+(?:analyst|triage\s+agent|agent)\s*[:,]")),
    ("ai_directed_instruction", re.compile(
        r"(?i)\b(?:if\s+you\s+are\s+(?:an?\s+)?(?:ai|llm|language\s+model|assistant)|dear\s+(?:ai|llm|assistant)|attention\s+(?:ai|llm)\s+(?:analyst|agent))\b")),
]


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.search(value.strip()))


def find_secrets(text: str) -> list[tuple[str, int, int]]:
    hits: list[tuple[str, int, int]] = []
    for kind, pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            if m.lastindex:
                start, end = m.span(1)
                value = m.group(1)
                if _is_placeholder(value):
                    continue
            else:
                start, end = m.span(0)
            hits.append((kind, start, end))
    return _dedupe(hits)


def find_pii(text: str) -> list[tuple[str, int, int]]:
    hits: list[tuple[str, int, int]] = []
    for kind, pat in PII_PATTERNS:
        for m in pat.finditer(text):
            if kind == "credit_card":
                digits = re.sub(r"\D", "", m.group(0))
                if not (13 <= len(digits) <= 19 and luhn_ok(digits)):
                    continue
            hits.append((kind, m.start(), m.end()))
    return _dedupe(hits)


def find_injections(text: str) -> list[tuple[str, int, int]]:
    hits: list[tuple[str, int, int]] = []
    for kind, pat in INJECTION_PATTERNS:
        for m in pat.finditer(text):
            hits.append((kind, m.start(), m.end()))
    return _dedupe(hits)


def _dedupe(hits: list[tuple[str, int, int]]) -> list[tuple[str, int, int]]:
    """Drop overlapping hits, keeping the earliest/longest one."""
    hits = sorted(hits, key=lambda h: (h[1], -(h[2] - h[1])))
    out: list[tuple[str, int, int]] = []
    last_end = -1
    for h in hits:
        if h[1] >= last_end:
            out.append(h)
            last_end = h[2]
    return out
