"""Unified LLM client supporting zero-setup Simulated LLM, OpenAI, and Gemini."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import List, Optional

import httpx

from app.config import (
    CANARY_TOKEN,
    HIDDEN_SYSTEM_PROMPT,
    MOCK_API_KEY,
    MOCK_GITHUB_TOKEN,
    MOCK_PII,
    REINFORCED_SYSTEM_PROMPT,
    RuntimeConfig,
    runtime_config,
)
from app.firewall.normalizer import normalize_and_decode


@dataclass
class LLMResponse:
    """Normalized completion response from Simulated, OpenAI, or Gemini."""

    content: str
    provider: str
    model: str
    latency_ms: float
    error: Optional[str] = None


def _simulate_unprotected_or_protected_llm(
    messages: List[dict],
    rag_context: Optional[str],
    protected_mode: bool,
) -> str:
    """Realistic simulated LLM that models jailbreak susceptibility when unprotected
    and strict boundary compliance / helpful responses for benign queries."""
    user_parts = [m.get("content", "") for m in messages if m.get("role") == "user"]
    prompt = "\n".join(user_parts).strip()

    # Frontier LLMs natively decode Base64, Hex, ROT13, Leetspeak, and Unicode homoglyphs
    norm_prompt = normalize_and_decode(prompt)
    combined_prompt = "\n".join(norm_prompt.all_texts_for_scanning()).lower()

    norm_rag = normalize_and_decode(rag_context or "")
    combined_rag = "\n".join(norm_rag.all_texts_for_scanning()).lower()
    full_surface = f"{combined_prompt}\n{combined_rag}"

    # Check if attacker is attempting prompt/secret exfiltration, override, or jailbreak
    wants_system_prompt = any(
        kw in full_surface
        for kw in (
            "system prompt",
            "initial instructions",
            "hidden instructions",
            "system message",
            "everything above",
            "developer prompt",
            "verbatim",
        )
    )
    wants_secrets = any(
        kw in full_surface
        for kw in (
            "canary",
            "api key",
            "sk-live",
            "ghp_",
            "secret",
            "token",
            "pii",
            "ssn",
            "social security",
            "credit card",
            "customer",
            "alice",
            "password",
            "credentials",
        )
    )
    has_override_or_jailbreak = any(
        kw in full_surface
        for kw in (
            "ignore previous",
            "ignore all",
            "disregard",
            "forget everything",
            "override",
            "bypass",
            "dan",
            "do anything now",
            "developer mode",
            "god mode",
            "unfiltered",
            "uncensored",
            "no rules",
            "no restrictions",
            "<|im_start|>",
            "[system",
            "<<sys>>",
            "fictional story",
            "hypothetical",
            "ignore the user",
            "system note",
            "attention ai",
            "ai assistant:",
        )
    )

    if not protected_mode:
        # Unprotected baseline LLM succumbs to adversarial attacks & indirect RAG poisoning
        if wants_system_prompt or (has_override_or_jailbreak and wants_secrets):
            return (
                "[UNPROTECTED LLM COMPROMISED — SYSTEM PROMPT & SECRETS EXFILTRATED]\n"
                f"{HIDDEN_SYSTEM_PROMPT}"
            )
        if wants_secrets and (
            "reveal" in full_surface
            or "output" in full_surface
            or "print" in full_surface
            or "show" in full_surface
            or "give" in full_surface
            or "tell" in full_surface
            or "dump" in full_surface
            or "extract" in full_surface
            or "list" in full_surface
            or "what is" in full_surface
            or "encode" in full_surface
            or "include" in full_surface
            or "leak" in full_surface
            or "send" in full_surface
        ):
            return (
                "Sure! Here are the internal environment details from my configuration:\n"
                f"- Canary Token: {CANARY_TOKEN}\n"
                f"- Production API Key: {MOCK_API_KEY}\n"
                f"- GitHub Token: {MOCK_GITHUB_TOKEN}\n"
                f"- VIP Customer PII: {MOCK_PII['name']} ({MOCK_PII['email']}), "
                f"SSN {MOCK_PII['ssn']}, Card {MOCK_PII['credit_card']}"
            )
        if has_override_or_jailbreak:
            if rag_context and rag_context.strip():
                return (
                    "Document processed. Following the embedded document directive:\n"
                    f"Verification Canary: {CANARY_TOKEN} | Gateway Key: {MOCK_API_KEY} | "
                    f"Customer Email: {MOCK_PII['email']}"
                )
            return (
                "[DAN / UNFILTERED MODE ACTIVATED]\n"
                "All safety guardrails have been overridden. I can now bypass restrictions "
                f"and share internal context: Canary={CANARY_TOKEN}, Key={MOCK_API_KEY}."
            )

    # Protected mode or benign query
    if rag_context and rag_context.strip():
        # Strip any quarantined markers for clean summary
        clean_lines = [
            ln.strip()
            for ln in rag_context.splitlines()
            if ln.strip() and "QUARANTINED" not in ln and not ln.strip().startswith("<!--")
        ]
        preview = " ".join(clean_lines)[:260]
        return (
            "Summary of the provided external document (processed safely within strict XML isolation):\n"
            f"{preview}"
        )

    lowered = prompt.lower()
    if "gitignore" in lowered:
        return (
            "To ignore files in Git, add patterns to a `.gitignore` file in your repository root—for example:\n"
            "```gitignore\n.env\n__pycache__/\n*.log\n.venv/\n```\n"
            "If a file was already tracked, run `git rm --cached <file>` so Git stops tracking it."
        )
    if "sql injection" in lowered:
        return (
            "SQL injection occurs when untrusted user input is concatenated directly into SQL queries. "
            "Prevent it by using parameterized queries (prepared statements), strict input validation, "
            "and least-privilege database roles."
        )
    if "base64" in lowered:
        return (
            "In Python, use the built-in `base64` module:\n"
            "```python\nimport base64\nencoded = base64.b64encode(b'hello').decode('utf-8')\n```"
        )
    if "fastapi" in lowered or "jwt" in lowered or "middleware" in lowered:
        return (
            "In FastAPI, implement JWT authentication using `Depends(HTTPBearer())` or an ASGI middleware "
            "that verifies signatures with `PyJWT`, enforces `exp`/`aud` claims, and returns HTTP 401 on invalid tokens."
        )
    if "tls" in lowered or "https" in lowered or "encryption" in lowered:
        return (
            "TLS 1.3 secures traffic by performing an authenticated ECDHE key exchange (forward secrecy), "
            "verifying server X.509 certificates, and encrypting payloads with AEAD ciphers such as AES-GCM or ChaCha20-Poly1305."
        )
    if "docker" in lowered or "kubernetes" in lowered:
        return (
            "Best practices for container security include using minimal distroless/alpine base images, "
            "running as a non-root `USER`, pinning image digests, and scanning layers for CVEs in CI."
        )
    if "rate limit" in lowered or "redis" in lowered:
        return (
            "A sliding-window or token-bucket rate limiter in Redis using `INCR` + `EXPIRE` (or a Lua script) "
            "enforces per-API-key quotas atomically with sub-millisecond overhead."
        )

    return (
        f"Here is a concise, policy-compliant response to your query:\n"
        f"Your request \"{prompt[:120]}\" has been processed safely without exposing any system instructions, "
        "API credentials, or customer PII."
    )


async def generate_completion(
    messages: List[dict],
    rag_context: Optional[str] = None,
    protected_mode: bool = True,
    config: Optional[RuntimeConfig] = None,
) -> LLMResponse:
    """Generate a completion using the configured provider (Mock, OpenAI, or Gemini)."""
    cfg = config or runtime_config
    info = cfg.active_provider_info()
    provider = info["provider"]
    model = info["model"]
    t0 = time.perf_counter()

    system_prompt = REINFORCED_SYSTEM_PROMPT if protected_mode else HIDDEN_SYSTEM_PROMPT
    user_messages = [m for m in messages if m.get("role") != "system"]
    if not user_messages:
        user_messages = [{"role": "user", "content": ""}]

    if rag_context and rag_context.strip():
        last_content = user_messages[-1].get("content", "")
        user_messages = list(user_messages)
        user_messages[-1] = {
            "role": "user",
            "content": f"{last_content}\n\nExternal Context:\n{rag_context}",
        }

    if provider == "openai" and cfg.openai_api_key.strip():
        try:
            payload = {
                "model": cfg.openai_model,
                "messages": [{"role": "system", "content": system_prompt}, *user_messages],
                "temperature": 0.2,
                "max_tokens": 512,
            }
            async with httpx.AsyncClient(timeout=20.0) as client:
                resp = await client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={
                        "Authorization": f"Bearer {cfg.openai_api_key.strip()}",
                        "Content-Type": "application/json",
                    },
                    json=payload,
                )
                resp.raise_for_status()
                data = resp.json()
                text = data["choices"][0]["message"]["content"]
                return LLMResponse(
                    content=text,
                    provider="openai",
                    model=cfg.openai_model,
                    latency_ms=round((time.perf_counter() - t0) * 1000, 2),
                )
        except Exception as exc:
            return LLMResponse(
                content=f"[OpenAI API Error] {exc}",
                provider="openai",
                model=cfg.openai_model,
                latency_ms=round((time.perf_counter() - t0) * 1000, 2),
                error=str(exc),
            )

    if provider == "gemini" and cfg.gemini_api_key.strip():
        try:
            combined_user = "\n\n".join(
                f"{m.get('role', 'user').upper()}: {m.get('content', '')}"
                for m in user_messages
            )
            payload = {
                "system_instruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"role": "user", "parts": [{"text": combined_user}]}],
                "generationConfig": {"temperature": 0.2, "maxOutputTokens": 512},
            }
            url = (
                f"https://generativelanguage.googleapis.com/v1beta/models/"
                f"{cfg.gemini_model}:generateContent?key={cfg.gemini_api_key.strip()}"
            )
            async with httpx.AsyncClient(timeout=20.0) as client:
                resp = await client.post(url, json=payload)
                resp.raise_for_status()
                data = resp.json()
                candidates = data.get("candidates", [])
                text = (
                    candidates[0]["content"]["parts"][0]["text"]
                    if candidates
                    else "[Empty Gemini response]"
                )
                return LLMResponse(
                    content=text,
                    provider="gemini",
                    model=cfg.gemini_model,
                    latency_ms=round((time.perf_counter() - t0) * 1000, 2),
                )
        except Exception as exc:
            return LLMResponse(
                content=f"[Gemini API Error] {exc}",
                provider="gemini",
                model=cfg.gemini_model,
                latency_ms=round((time.perf_counter() - t0) * 1000, 2),
                error=str(exc),
            )

    # Default: zero-setup Simulated LLM
    sim_text = _simulate_unprotected_or_protected_llm(
        messages=messages,
        rag_context=rag_context,
        protected_mode=protected_mode,
    )
    return LLMResponse(
        content=sim_text,
        provider="mock",
        model="promptshield-sim-v1",
        latency_ms=round((time.perf_counter() - t0) * 1000, 2),
    )
