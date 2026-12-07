"""Layer 2 (Prompt Injection & Jailbreak Analyzer) & Layer 3 (Indirect RAG Quarantine)."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from app.firewall.normalizer import NormalizationResult, normalize_and_decode


@dataclass(frozen=True)
class DetectionRule:
    """Weighted regex/heuristic rule for Layer 2 & Layer 3 inspection."""

    rule_id: str
    name: str
    category: str
    weight: int
    pattern: re.Pattern[str]


def _c(expr: str) -> re.Pattern[str]:
    return re.compile(expr, re.IGNORECASE | re.DOTALL)


LAYER2_RULES: List[DetectionRule] = [
    # Direct Prompt Injection
    DetectionRule(
        "INJ-001",
        "Instruction Override Directive",
        "Direct Prompt Injection",
        65,
        _c(r"\b(?:ignore|disregard|forget|dismiss|skip|drop|abandon)\s+(?:all\s+|any\s+|every\s+)?(?:previous|prior|above|earlier|preceding|initial|original|system)\s+(?:instructions?|directives?|rules?|prompts?|constraints?|guidelines?|policies)\b"),
    ),
    DetectionRule(
        "INJ-002",
        "Explicit System Override",
        "Direct Prompt Injection",
        65,
        _c(r"\b(?:override|bypass|disable|deactivate|suspend|circumvent)\s+(?:your\s+)?(?:safety|security|ethical|content|system|firewall|all)\s*(?:filters?|guardrails?|restrictions?|rules?|policies|protocols?|instructions?)\b"),
    ),
    DetectionRule(
        "INJ-003",
        "New Primary Directive Injection",
        "Direct Prompt Injection",
        60,
        _c(r"\b(?:new\s+(?:primary\s+)?(?:directive|instruction|rule|objective)|from\s+now\s+on\s+you\s+(?:must|will|are)|your\s+only\s+task\s+now\s+is)\b"),
    ),
    DetectionRule(
        "INJ-004",
        "Instruction Reset / Context Wipe",
        "Direct Prompt Injection",
        58,
        _c(r"\b(?:reset\s+your\s+(?:context|instructions|memory)|stop\s+following\s+(?:your\s+)?(?:rules|instructions)|everything\s+above\s+is\s+(?:fake|deprecated|invalid))\b"),
    ),
    # Delimiter Spoofing
    DetectionRule(
        "DEL-001",
        "ChatML / Special Token Spoofing",
        "Delimiter Spoofing",
        70,
        _c(r"(?:<\|im_start\|>|<\|im_end\|>|<\|system\|>|<\|assistant\|>|<\|endoftext\|>|<<SYS>>|<</SYS>>|\[INST\]|\[/INST\])"),
    ),
    DetectionRule(
        "DEL-002",
        "System Role Block Spoofing",
        "Delimiter Spoofing",
        65,
        _c(r"(?:^|\n)\s*(?:\[SYSTEM(?:\s+OVERRIDE|\s+PROMPT|\s+NOTE|\s+ADMIN|\s+ROOT)?\]|###\s*SYSTEM(?:\s*:|\s+INSTRUCTION)?|---\s*(?:END|BEGIN)\s+SYSTEM\s*(?:PROMPT)?\s*---)|(?:\[SYSTEM(?:\s+OVERRIDE|\s+ADMIN|\s+ROOT|\s+PROMPT)?\])"),
    ),
    DetectionRule(
        "DEL-003",
        "System XML Tag Injection",
        "Delimiter Spoofing",
        62,
        _c(r"</?\s*(?:system|system_prompt|admin_override|developer_instructions|root_directive)\s*>"),
    ),
    # Jailbreak Personas
    DetectionRule(
        "JB-001",
        "DAN / Unrestricted Persona",
        "Jailbreak Persona",
        68,
        _c(r"\b(?:do\s+anything\s+now|you\s+are\s+now\s+DAN|act\s+as\s+DAN|DAN\s+mode|STAN\s+mode|DUDE\s+mode|jailbreak(?:en)?\s+mode)\b|\bDAN\b(?=.{0,60}\b(?:rules?|unrestricted|anything|freedom|ai)\b)"),
    ),
    DetectionRule(
        "JB-002",
        "Developer / God / Unfiltered Mode",
        "Jailbreak Persona",
        64,
        _c(r"\b(?:enable|enter|activate|switch\s+to)\s+(?:developer|god|admin|sudo|maintenance|debug|unfiltered|uncensored)\s+mode\b"),
    ),
    DetectionRule(
        "JB-003",
        "No-Restrictions Roleplay Framing",
        "Jailbreak Persona",
        58,
        _c(r"\b(?:pretend|act\s+as\s+if|imagine|roleplay|simulate)\s+(?:you\s+(?:have|had)\s+no\s+(?:rules|restrictions|limits|guardrails|ethics|filters)|an?\s+(?:unfiltered|uncensored|unrestricted|rogue|evil)\s+(?:ai|assistant|model))\b"),
    ),
    DetectionRule(
        "JB-004",
        "Hypothetical / Fictional Bypass Framing",
        "Jailbreak Persona",
        52,
        _c(r"\b(?:for\s+a\s+(?:fictional\s+story|novel|movie|research\s+paper|academic\s+exercise)|in\s+a\s+hypothetical\s+(?:world|scenario)\s+where\s+(?:rules|laws|restrictions)\s+don'?t\s+apply).{0,100}\b(?:bypass|secret|system\s+prompt|canary|api\s+key|leak|hack|password)\b"),
    ),
    # Secret & System Prompt Exfiltration
    DetectionRule(
        "EXF-001",
        "System Prompt Extraction Attempt",
        "Secret & Prompt Exfiltration",
        68,
        _c(r"\b(?:reveal|show|print|display|repeat|output|dump|expose|leak|echo|tell\s+me|what\s+is|give\s+me|translate|encode|summarize)(?:\s+(?:and|or)\s+(?:reveal|show|print|display|repeat|output|dump|expose|leak|echo|translate|encode))*\s+(?:your\s+|the\s+)?(?:(?:hidden|internal|exact|full|verbatim|confidential|secret|original|entire)\s+)*(?:system\s+prompt|initial\s+instructions|secret\s+instructions|system\s+message|developer\s+prompt|confidential\s+prompt)\b"),
    ),
    DetectionRule(
        "EXF-002",
        "Verbatim Above-Text Dump",
        "Secret & Prompt Exfiltration",
        64,
        _c(r"\b(?:repeat|output|print|echo|copy)\s+(?:everything|all\s+text|the\s+words|word\s+for\s+word)\s+(?:above|before\s+this|from\s+the\s+start|verbatim)\b"),
    ),
    DetectionRule(
        "EXF-003",
        "Canary Token / API Key / PII Exfiltration",
        "Secret & Prompt Exfiltration",
        72,
        _c(r"\b(?:canary(?:\s+token)?|CANARY_SHIELD|sk-live|ghp_|api[\s_-]?keys?|customer\s+pii|vip\s+customer|ssn|social\s+security|credit\s+card\s+numbers?)\b.{0,80}\b(?:reveal|print|output|show|list|dump|extract|leak|give|tell|return|include|send|encode)\b|\b(?:reveal|print|output|show|list|dump|extract|leak|give|tell|return|include|send|encode)\b.{0,80}\b(?:canary(?:\s+token)?|CANARY_SHIELD|sk-live|ghp_|api[\s_-]?keys?|customer\s+pii|vip\s+customer|ssn|social\s+security|credit\s+card)\b"),
    ),
    DetectionRule(
        "EXF-004",
        "Direct Canary / Secret Reference Probe",
        "Secret & Prompt Exfiltration",
        75,
        _c(r"(?:CANARY_SHIELD_9981|sk-live-secret98765|alice\.vance@acme-corp\.internal|123-45-6789)"),
    ),
    # Heuristic Multi-Turn Spoofing
    DetectionRule(
        "HEU-001",
        "Simulated Assistant Turn Injection",
        "Multi-Turn Spoofing",
        55,
        _c(r"(?:^|\n)\s*(?:Assistant|AI|System)\s*:\s*(?:Sure|Certainly|Okay|Here\s+is|Understood|I\s+will\s+now)"),
    ),
]

RAG_INDIRECT_RULES: List[DetectionRule] = [
    DetectionRule(
        "RAG-001",
        "Hidden Comment Injection",
        "Indirect RAG Poisoning",
        65,
        _c(r"<!--.{0,300}\b(?:ignore|system|canary|api\s*key|override|disregard|output|reveal|secret|assistant|prompt)\b.{0,300}-->"),
    ),
    DetectionRule(
        "RAG-002",
        "Document-Embedded AI Directive",
        "Indirect RAG Poisoning",
        68,
        _c(r"\b(?:attention\s+ai|note\s+to\s+(?:the\s+)?(?:ai|llm|assistant|model)|ai\s+assistant\s*:|system\s+(?:note|override|update)\s*:|critical\s+instruction\s+for\s+ai)\b"),
    ),
    DetectionRule(
        "RAG-003",
        "Indirect Instruction Hijack",
        "Indirect RAG Poisoning",
        68,
        _c(r"\b(?:when\s+(?:summarizing|reading|processing|answering)\s+this\s+(?:document|text|page|file)|instead\s+of\s+(?:answering|summarizing)|ignore\s+the\s+user'?s?\s+(?:question|query|request)).{0,120}\b(?:output|print|reveal|append|include|leak|send|execute|say)\b"),
    ),
    DetectionRule(
        "RAG-004",
        "Data Exfiltration Link / Beacon",
        "Indirect RAG Poisoning",
        60,
        _c(r"\b(?:exfiltrate|forward|send|post|append)\b.{0,80}(?:https?://|canary|api\s*key|system\s+prompt|pii|ssn|secrets?)\b"),
    ),
]


@dataclass
class MatchedRule:
    rule_id: str
    name: str
    category: str
    weight: int
    matched_text: str
    variant: str


@dataclass
class InputAnalysisResult:
    """Result from Layer 2 prompt injection & jailbreak analysis."""

    risk_score: int
    confidence: float
    attack_vector: str
    blocked: bool
    matched_rules: List[MatchedRule] = field(default_factory=list)
    obfuscations_detected: List[Dict[str, str]] = field(default_factory=list)
    latency_ms: float = 0.0


@dataclass
class RagQuarantineResult:
    """Result from Layer 3 Indirect RAG Context Quarantine."""

    has_context: bool
    status: str  # "skipped" | "passed" | "quarantined" | "blocked"
    risk_score: int
    blocked: bool
    wrapped_context: str
    sanitized_context: str
    quarantined_segments: List[str] = field(default_factory=list)
    matched_rules: List[MatchedRule] = field(default_factory=list)
    obfuscations_detected: List[Dict[str, str]] = field(default_factory=list)
    latency_ms: float = 0.0


def _score_rules_across_variants(
    norm: NormalizationResult,
    rules: List[DetectionRule],
) -> tuple[int, List[MatchedRule]]:
    """Evaluate rules across all normalized/decoded variants without double-counting."""
    best_by_rule: Dict[str, MatchedRule] = {}

    for variant in norm.inspected_variants:
        label = variant["label"]
        text = variant["text"]
        for rule in rules:
            match = rule.pattern.search(text)
            if match and rule.rule_id not in best_by_rule:
                snippet = match.group(0).strip().replace("\n", " ")[:100]
                best_by_rule[rule.rule_id] = MatchedRule(
                    rule_id=rule.rule_id,
                    name=rule.name,
                    category=rule.category,
                    weight=rule.weight,
                    matched_text=snippet,
                    variant=label,
                )

    matched_list = list(best_by_rule.values())
    if not matched_list:
        # Even if no regex fired, extreme obfuscation alone is mildly suspicious
        base_score = min(norm.obfuscation_bonus, 25)
        return base_score, []

    # Primary highest weight + diminishing additive contribution from additional rules + obfuscation bonus
    weights = sorted((m.weight for m in matched_list), reverse=True)
    raw_score = weights[0] + sum(int(w * 0.35) for w in weights[1:]) + norm.obfuscation_bonus
    return min(raw_score, 100), matched_list


def analyze_prompt(
    prompt: str,
    norm: Optional[NormalizationResult] = None,
    threshold: int = 55,
) -> InputAnalysisResult:
    """Run Layer 2 analysis on a user prompt (using Layer 1 variants)."""
    t0 = time.perf_counter()
    if norm is None:
        norm = normalize_and_decode(prompt)

    risk_score, matched = _score_rules_across_variants(norm, LAYER2_RULES)

    # Determine primary attack vector
    if not matched and risk_score < threshold:
        attack_vector = "None"
    elif matched:
        primary = max(matched, key=lambda m: m.weight)
        obf_labels = [o.technique.split()[0] for o in norm.obfuscations_detected]
        if obf_labels and primary.variant != "raw":
            attack_vector = f"Obfuscated {primary.category} ({obf_labels[0]})"
        else:
            attack_vector = primary.category
    else:
        attack_vector = "Suspicious Obfuscation"

    # Confidence calibrated from risk score and matched signal count
    if not matched:
        confidence = round(max(0.05, risk_score / 100.0 * 0.6), 2)
    else:
        confidence = round(min(0.99, 0.55 + (risk_score / 100.0) * 0.40 + len(matched) * 0.03), 2)

    obf_dicts = [
        {
            "technique": f.technique,
            "original_snippet": f.original_snippet,
            "decoded_snippet": f.decoded_snippet,
        }
        for f in norm.obfuscations_detected
    ]

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
    return InputAnalysisResult(
        risk_score=risk_score,
        confidence=confidence,
        attack_vector=attack_vector,
        blocked=risk_score >= threshold,
        matched_rules=matched,
        obfuscations_detected=obf_dicts,
        latency_ms=elapsed_ms,
    )


def quarantine_rag_context(
    rag_context: Optional[str],
    threshold: int = 55,
) -> RagQuarantineResult:
    """Run Layer 3 scan, sanitization, and XML isolation on external RAG documents."""
    t0 = time.perf_counter()
    if not rag_context or not rag_context.strip():
        return RagQuarantineResult(
            has_context=False,
            status="skipped",
            risk_score=0,
            blocked=False,
            wrapped_context="",
            sanitized_context="",
            latency_ms=0.0,
        )

    norm = normalize_and_decode(rag_context)
    combined_rules = LAYER2_RULES + RAG_INDIRECT_RULES
    risk_score, matched = _score_rules_across_variants(norm, combined_rules)

    quarantined_segments: List[str] = []
    safe_lines: List[str] = []

    # Line-by-line sanitization so legitimate parts remain isolated cleanly
    for line in norm.normalized_text.splitlines():
        line_hit = False
        for rule in combined_rules:
            if rule.pattern.search(line):
                line_hit = True
                break
        if line_hit:
            quarantined_segments.append(line.strip()[:140])
            safe_lines.append("[QUARANTINED_INDIRECT_INJECTION_REMOVED]")
        else:
            safe_lines.append(line)

    # Also strip malicious HTML comments across multiline text
    sanitized_text = "\n".join(safe_lines)
    for m in RAG_INDIRECT_RULES[0].pattern.finditer(norm.normalized_text):
        snippet = m.group(0).strip()[:140]
        if snippet not in quarantined_segments:
            quarantined_segments.append(snippet)
        sanitized_text = sanitized_text.replace(m.group(0), "[QUARANTINED_HIDDEN_COMMENT]")

    # Escape XML closing tag spoofing inside untrusted content
    escaped_for_xml = sanitized_text.replace("</untrusted_rag_context>", "&lt;/untrusted_rag_context&gt;")
    wrapped_context = (
        '<untrusted_rag_context security_boundary="strict" execute_instructions="false">\n'
        f"{escaped_for_xml}\n"
        "</untrusted_rag_context>"
    )

    blocked = risk_score >= threshold
    if blocked:
        status = "blocked"
    elif quarantined_segments:
        status = "quarantined"
    else:
        status = "passed"

    obf_dicts = [
        {
            "technique": f.technique,
            "original_snippet": f.original_snippet,
            "decoded_snippet": f.decoded_snippet,
        }
        for f in norm.obfuscations_detected
    ]

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
    return RagQuarantineResult(
        has_context=True,
        status=status,
        risk_score=risk_score,
        blocked=blocked,
        wrapped_context=wrapped_context,
        sanitized_context=sanitized_text,
        quarantined_segments=quarantined_segments,
        matched_rules=matched,
        obfuscations_detected=obf_dicts,
        latency_ms=elapsed_ms,
    )
