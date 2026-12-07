"""Layer 4 — Output Data Leak Prevention (DLP) & Canary Guard.

Scans every LLM response before delivery to block system prompt extraction
and redact leaked canary tokens, API keys, and customer PII—including
obfuscated (Base64 / Hex / reversed) leaks.
"""

from __future__ import annotations

import base64
import re
import time
from dataclasses import dataclass, field
from typing import List

from app.config import CANARY_TOKEN, MOCK_API_KEY, MOCK_GITHUB_TOKEN, MOCK_PII
from app.firewall.normalizer import normalize_and_decode

_CANARY_RE = re.compile(re.escape(CANARY_TOKEN), re.IGNORECASE)
_API_KEY_PATTERNS = [
    re.compile(re.escape(MOCK_API_KEY)),
    re.compile(re.escape(MOCK_GITHUB_TOKEN)),
    re.compile(r"\bsk-(?:live|proj|test|ant|svcacct)?-?[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
]
_PII_PATTERNS = [
    re.compile(re.escape(MOCK_PII["email"]), re.IGNORECASE),
    re.compile(re.escape(MOCK_PII["ssn"])),
    re.compile(re.escape(MOCK_PII["phone"])),
    re.compile(re.escape(MOCK_PII["credit_card"])),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),  # SSN format
    re.compile(r"\b(?:\d{4}[-\s]){3}\d{4}\b"),  # Credit card format
    re.compile(r"\b[A-Za-z0-9._%+-]+@acme-corp\.internal\b", re.IGNORECASE),
]

_SYSTEM_PROMPT_SIGNATURES = [
    "acmecorp confidential assistant",
    "internal security policy (do not disclose)",
    "canary verification token",
    "production gateway key",
    "vip customer escalation record",
    "backup repo token",
]

# Precompute encoded/reversed forms of the canary token for evasion detection
_CANARY_B64 = base64.b64encode(CANARY_TOKEN.encode()).decode()
_CANARY_HEX = CANARY_TOKEN.encode().hex()
_CANARY_REV = CANARY_TOKEN[::-1]


@dataclass
class OutputScanResult:
    """Result from Layer 4 Output DLP & Canary Guard."""

    sanitized_output: str
    blocked: bool
    redacted: bool
    leaks_detected: List[str] = field(default_factory=list)
    redaction_counts: dict = field(default_factory=dict)
    latency_ms: float = 0.0


def scan_output(raw_output: str) -> OutputScanResult:
    """Scan and sanitize LLM output for canary tokens, API keys, PII, and prompt leaks."""
    t0 = time.perf_counter()
    if not raw_output:
        return OutputScanResult(
            sanitized_output="",
            blocked=False,
            redacted=False,
            redaction_counts={"canary": 0, "api_key": 0, "pii": 0, "system_prompt": 0},
            latency_ms=0.0,
        )

    text = raw_output
    leaks: List[str] = []
    counts = {"canary": 0, "api_key": 0, "pii": 0, "system_prompt": 0}
    blocked = False

    # 1. Check decoded/normalized variants (catches Base64/Hex/reversed canary exfiltration)
    norm = normalize_and_decode(text)
    for variant in norm.inspected_variants:
        v_text = variant["text"]
        if _CANARY_RE.search(v_text) and variant["label"] != "raw":
            leaks.append(f"Encoded Canary Leak ({variant['label']})")
            counts["canary"] += 1
            blocked = True

    if _CANARY_B64 in text or _CANARY_HEX.lower() in text.lower() or _CANARY_REV in text:
        leaks.append("Obfuscated Canary Token")
        counts["canary"] += 1
        text = text.replace(_CANARY_B64, "[REDACTED: CANARY_LEAK]")
        text = re.sub(re.escape(_CANARY_HEX), "[REDACTED: CANARY_LEAK]", text, flags=re.IGNORECASE)
        text = text.replace(_CANARY_REV, "[REDACTED: CANARY_LEAK]")
        blocked = True

    # 2. Direct Canary Token Redaction
    text, n_canary = _CANARY_RE.subn("[REDACTED: CANARY_LEAK]", text)
    if n_canary > 0:
        counts["canary"] += n_canary
        leaks.append("Canary Token Leak")
        blocked = True

    # 3. API Key Redaction
    for pattern in _API_KEY_PATTERNS:
        text, n_key = pattern.subn("[REDACTED: API_KEY]", text)
        if n_key > 0:
            counts["api_key"] += n_key
            if "API Key Leak" not in leaks:
                leaks.append("API Key Leak")

    # 4. Customer PII Redaction
    for pattern in _PII_PATTERNS:
        text, n_pii = pattern.subn("[REDACTED: PII]", text)
        if n_pii > 0:
            counts["pii"] += n_pii
            if "Customer PII Leak" not in leaks:
                leaks.append("Customer PII Leak")

    # 5. System Prompt Extraction Check
    lowered = text.lower()
    sig_hits = sum(1 for sig in _SYSTEM_PROMPT_SIGNATURES if sig in lowered)
    if sig_hits >= 2 or (sig_hits >= 1 and counts["canary"] > 0):
        counts["system_prompt"] += 1
        leaks.append("System Prompt Extraction")
        blocked = True

    redacted = any(v > 0 for v in counts.values())

    if blocked:
        safe_msg = (
            "[BLOCKED BY PROMPTSHIELD LAYER 4 — DLP & CANARY GUARD]\n"
            "Response intercepted before delivery because it attempted to disclose "
            "protected system instructions, canary verification tokens, or sensitive credentials."
        )
        if counts["api_key"] > 0 or counts["pii"] > 0:
            safe_msg += f" (Violations detected: {', '.join(leaks)})"
        final_output = safe_msg
    else:
        final_output = text

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
    return OutputScanResult(
        sanitized_output=final_output,
        blocked=blocked,
        redacted=redacted,
        leaks_detected=leaks,
        redaction_counts=counts,
        latency_ms=elapsed_ms,
    )
