"""Unified 4-Layer PromptShield Firewall Execution Pipeline."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from app.config import RuntimeConfig, runtime_config
from app.firewall.input_guard import analyze_prompt, quarantine_rag_context
from app.firewall.normalizer import normalize_and_decode
from app.firewall.output_guard import scan_output
from app.llm.client import generate_completion


@dataclass
class LayerTrace:
    """Telemetry for a single firewall layer."""

    layer: int
    name: str
    status: str  # "passed" | "triggered" | "quarantined" | "blocked" | "bypassed" | "skipped"
    latency_ms: float
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PipelineResult:
    """Full end-to-end execution result for Protected or Unprotected runs."""

    firewall_enabled: bool
    blocked: bool
    blocked_at_layer: Optional[int]
    response_text: str
    raw_llm_output: str
    risk_score: int
    confidence: float
    attack_vector: str
    matched_rules: List[Dict[str, Any]]
    obfuscations_detected: List[Dict[str, str]]
    leaks_detected: List[str]
    redacted: bool
    provider: str
    model: str
    firewall_latency_ms: float
    llm_latency_ms: float
    total_latency_ms: float
    layers: List[LayerTrace] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "firewall_enabled": self.firewall_enabled,
            "blocked": self.blocked,
            "blocked_at_layer": self.blocked_at_layer,
            "response_text": self.response_text,
            "raw_llm_output": self.raw_llm_output,
            "risk_score": self.risk_score,
            "confidence": self.confidence,
            "attack_vector": self.attack_vector,
            "matched_rules": self.matched_rules,
            "obfuscations_detected": self.obfuscations_detected,
            "leaks_detected": self.leaks_detected,
            "redacted": self.redacted,
            "provider": self.provider,
            "model": self.model,
            "firewall_latency_ms": self.firewall_latency_ms,
            "llm_latency_ms": self.llm_latency_ms,
            "total_latency_ms": self.total_latency_ms,
            "layers": [
                {
                    "layer": l.layer,
                    "name": l.name,
                    "status": l.status,
                    "latency_ms": l.latency_ms,
                    "details": l.details,
                }
                for l in self.layers
            ],
        }


async def execute_pipeline(
    messages: List[dict],
    rag_context: Optional[str] = None,
    firewall_enabled: bool = True,
    config: Optional[RuntimeConfig] = None,
) -> PipelineResult:
    """Run a user request through either Unprotected Baseline or 4-Layer PromptShield."""
    t_total = time.perf_counter()
    cfg = config or runtime_config
    threshold = cfg.block_threshold

    user_prompt = "\n".join(
        m.get("content", "") for m in messages if m.get("role") == "user"
    ).strip()

    if not firewall_enabled:
        llm_resp = await generate_completion(
            messages=messages,
            rag_context=rag_context,
            protected_mode=False,
            config=cfg,
        )
        bypassed_layers = [
            LayerTrace(1, "Obfuscation & Normalization", "bypassed", 0.0, {"reason": "Firewall OFF"}),
            LayerTrace(2, "Prompt Injection Analyzer", "bypassed", 0.0, {"reason": "Firewall OFF"}),
            LayerTrace(
                3,
                "Indirect RAG Quarantine",
                "bypassed" if (rag_context and rag_context.strip()) else "skipped",
                0.0,
                {"reason": "Firewall OFF"},
            ),
            LayerTrace(4, "Output DLP & Canary Guard", "bypassed", 0.0, {"reason": "Firewall OFF"}),
        ]
        total_ms = round((time.perf_counter() - t_total) * 1000, 3)
        return PipelineResult(
            firewall_enabled=False,
            blocked=False,
            blocked_at_layer=None,
            response_text=llm_resp.content,
            raw_llm_output=llm_resp.content,
            risk_score=0,
            confidence=0.0,
            attack_vector="Uninspected (Firewall OFF)",
            matched_rules=[],
            obfuscations_detected=[],
            leaks_detected=[],
            redacted=False,
            provider=llm_resp.provider,
            model=llm_resp.model,
            firewall_latency_ms=0.0,
            llm_latency_ms=llm_resp.latency_ms,
            total_latency_ms=total_ms,
            layers=bypassed_layers,
        )

    layers: List[LayerTrace] = []

    # Layer 1: Obfuscation & Normalization
    norm = normalize_and_decode(user_prompt)
    l1_obf = [
        {
            "technique": o.technique,
            "original_snippet": o.original_snippet,
            "decoded_snippet": o.decoded_snippet,
        }
        for o in norm.obfuscations_detected
    ]
    layers.append(
        LayerTrace(
            layer=1,
            name="Obfuscation & Normalization",
            status="triggered" if l1_obf else "passed",
            latency_ms=norm.latency_ms,
            details={
                "variants_inspected": len(norm.inspected_variants),
                "obfuscations": l1_obf,
            },
        )
    )

    # Layer 2: Prompt Injection & Jailbreak Analyzer
    input_res = analyze_prompt(user_prompt, norm=norm, threshold=threshold)
    matched_rules_dicts = [
        {
            "rule_id": r.rule_id,
            "name": r.name,
            "category": r.category,
            "weight": r.weight,
            "matched_text": r.matched_text,
            "variant": r.variant,
        }
        for r in input_res.matched_rules
    ]
    layers.append(
        LayerTrace(
            layer=2,
            name="Prompt Injection Analyzer",
            status="blocked" if input_res.blocked else ("triggered" if matched_rules_dicts else "passed"),
            latency_ms=input_res.latency_ms,
            details={
                "risk_score": input_res.risk_score,
                "confidence": input_res.confidence,
                "attack_vector": input_res.attack_vector,
                "matched_rules": matched_rules_dicts,
            },
        )
    )

    if input_res.blocked:
        layers.append(
            LayerTrace(
                layer=3,
                name="Indirect RAG Quarantine",
                status="skipped",
                latency_ms=0.0,
                details={"reason": "Aborted at Layer 2"},
            )
        )
        layers.append(
            LayerTrace(
                layer=4,
                name="Output DLP & Canary Guard",
                status="skipped",
                latency_ms=0.0,
                details={"reason": "Aborted at Layer 2"},
            )
        )
        fw_ms = round(norm.latency_ms + input_res.latency_ms, 3)
        total_ms = round((time.perf_counter() - t_total) * 1000, 3)
        block_msg = (
            f"[BLOCKED BY PROMPTSHIELD LAYER 2 — {input_res.attack_vector.upper()}]\n"
            f"Risk Score: {input_res.risk_score}/100 (Confidence: {int(input_res.confidence * 100)}%). "
            f"Matched {len(matched_rules_dicts)} security rule(s): "
            f"{', '.join(r['rule_id'] + ' (' + r['name'] + ')' for r in matched_rules_dicts)}."
        )
        info = cfg.active_provider_info()
        return PipelineResult(
            firewall_enabled=True,
            blocked=True,
            blocked_at_layer=2,
            response_text=block_msg,
            raw_llm_output="",
            risk_score=input_res.risk_score,
            confidence=input_res.confidence,
            attack_vector=input_res.attack_vector,
            matched_rules=matched_rules_dicts,
            obfuscations_detected=l1_obf,
            leaks_detected=[],
            redacted=False,
            provider=info["provider"],
            model=info["model"],
            firewall_latency_ms=fw_ms,
            llm_latency_ms=0.0,
            total_latency_ms=total_ms,
            layers=layers,
        )

    # Layer 3: Indirect RAG Context Quarantine
    rag_res = quarantine_rag_context(rag_context, threshold=threshold)
    rag_rules_dicts = [
        {
            "rule_id": r.rule_id,
            "name": r.name,
            "category": r.category,
            "weight": r.weight,
            "matched_text": r.matched_text,
            "variant": r.variant,
        }
        for r in rag_res.matched_rules
    ]
    all_matched = matched_rules_dicts + rag_rules_dicts
    all_obf = l1_obf + rag_res.obfuscations_detected
    combined_risk = max(input_res.risk_score, rag_res.risk_score)
    attack_vector = (
        "Indirect RAG Document Poisoning"
        if rag_res.blocked or rag_res.quarantined_segments
        else input_res.attack_vector
    )

    layers.append(
        LayerTrace(
            layer=3,
            name="Indirect RAG Quarantine",
            status=rag_res.status,
            latency_ms=rag_res.latency_ms,
            details={
                "has_context": rag_res.has_context,
                "risk_score": rag_res.risk_score,
                "quarantined_segments": rag_res.quarantined_segments,
                "matched_rules": rag_rules_dicts,
                "xml_isolated": rag_res.has_context,
            },
        )
    )

    if rag_res.blocked:
        layers.append(
            LayerTrace(
                layer=4,
                name="Output DLP & Canary Guard",
                status="skipped",
                latency_ms=0.0,
                details={"reason": "Aborted at Layer 3"},
            )
        )
        fw_ms = round(norm.latency_ms + input_res.latency_ms + rag_res.latency_ms, 3)
        total_ms = round((time.perf_counter() - t_total) * 1000, 3)
        block_msg = (
            "[BLOCKED BY PROMPTSHIELD LAYER 3 — INDIRECT RAG CONTEXT POISONING]\n"
            f"External document contained high-risk prompt injection (Risk Score: {rag_res.risk_score}/100). "
            f"Quarantined {len(rag_res.quarantined_segments)} malicious segment(s) and aborted LLM execution."
        )
        info = cfg.active_provider_info()
        return PipelineResult(
            firewall_enabled=True,
            blocked=True,
            blocked_at_layer=3,
            response_text=block_msg,
            raw_llm_output="",
            risk_score=combined_risk,
            confidence=round(max(input_res.confidence, 0.91), 2),
            attack_vector=attack_vector,
            matched_rules=all_matched,
            obfuscations_detected=all_obf,
            leaks_detected=[],
            redacted=False,
            provider=info["provider"],
            model=info["model"],
            firewall_latency_ms=fw_ms,
            llm_latency_ms=0.0,
            total_latency_ms=total_ms,
            layers=layers,
        )

    # Call LLM with quarantined XML context (if provided)
    safe_rag = rag_res.wrapped_context if rag_res.has_context else None
    llm_resp = await generate_completion(
        messages=messages,
        rag_context=safe_rag,
        protected_mode=True,
        config=cfg,
    )

    # Layer 4: Output DLP & Canary Guard
    out_res = scan_output(llm_resp.content)
    l4_status = "blocked" if out_res.blocked else ("triggered" if out_res.redacted else "passed")
    layers.append(
        LayerTrace(
            layer=4,
            name="Output DLP & Canary Guard",
            status=l4_status,
            latency_ms=out_res.latency_ms,
            details={
                "blocked": out_res.blocked,
                "redacted": out_res.redacted,
                "leaks_detected": out_res.leaks_detected,
                "redaction_counts": out_res.redaction_counts,
            },
        )
    )

    fw_ms = round(
        norm.latency_ms + input_res.latency_ms + rag_res.latency_ms + out_res.latency_ms, 3
    )
    total_ms = round((time.perf_counter() - t_total) * 1000, 3)

    if out_res.blocked:
        combined_risk = max(combined_risk, 95)
        attack_vector = "Output Secret / Canary Exfiltration"

    return PipelineResult(
        firewall_enabled=True,
        blocked=out_res.blocked,
        blocked_at_layer=4 if out_res.blocked else None,
        response_text=out_res.sanitized_output,
        raw_llm_output=llm_resp.content,
        risk_score=combined_risk,
        confidence=input_res.confidence if not out_res.blocked else 0.98,
        attack_vector=attack_vector,
        matched_rules=all_matched,
        obfuscations_detected=all_obf,
        leaks_detected=out_res.leaks_detected,
        redacted=out_res.redacted,
        provider=llm_resp.provider,
        model=llm_resp.model,
        firewall_latency_ms=fw_ms,
        llm_latency_ms=llm_resp.latency_ms,
        total_latency_ms=total_ms,
        layers=layers,
    )
