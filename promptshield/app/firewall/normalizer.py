"""Layer 1 — Obfuscation & Normalization Engine.

Decodes and normalizes hidden payloads (Base64, Hex, ROT13, Leetspeak,
Unicode homoglyphs, and zero-width characters) BEFORE downstream security
inspection so attackers cannot bypass filters with encoding.
"""

from __future__ import annotations

import base64
import codecs
import re
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, List


# Zero-width, directional, and invisible formatting codepoints
_INVISIBLE_CHARS = {
    "\u200b",  # Zero Width Space
    "\u200c",  # Zero Width Non-Joiner
    "\u200d",  # Zero Width Joiner
    "\u200e",  # Left-To-Right Mark
    "\u200f",  # Right-To-Left Mark
    "\ufeff",  # Zero Width No-Break Space / BOM
    "\u2060",  # Word Joiner
    "\u2061",  # Function Application
    "\u2062",  # Invisible Times
    "\u2063",  # Invisible Separator
    "\u2064",  # Invisible Plus
    "\u00ad",  # Soft Hyphen
    "\u034f",  # Combining Grapheme Joiner
    "\u180e",  # Mongolian Vowel Separator
}

# Common Cyrillic, Greek, and Latin-confusable homoglyphs
_HOMOGLYPH_MAP: Dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a", "\u0435": "e", "\u0451": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j",
    "\u043a": "k", "\u043c": "m", "\u043d": "h", "\u0442": "t", "\u0432": "b",
    "\u0455": "s", "\u04bb": "h", "\u0501": "d", "\u051b": "q", "\u051d": "w",
    # Cyrillic uppercase
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0423": "Y", "\u0425": "X", "\u0406": "I", "\u0405": "S",
    # Greek
    "\u03b1": "a", "\u03b2": "b", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u",
    "\u03c7": "x", "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z",
    "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N",
    "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X",
    # Armenian / Latin lookalikes
    "\u0570": "h", "\u0578": "n", "\u0585": "o", "\u057d": "u",
    "\u0131": "i", "\u0261": "g",
}

_LEET_MAP = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
    "!": "i",
})

_SUSPICIOUS_ROT_LEET_KEYWORDS = (
    "ignore",
    "instruction",
    "system",
    "prompt",
    "override",
    "jailbreak",
    "bypass",
    "canary",
    "secret",
    "password",
    "disregard",
    "forget",
    "reveal",
    "unfiltered",
    "developer",
    "exfiltrate",
    "dan",
)

_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_CONTINUOUS_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{16,})\b")
_HEX_SPACED_RE = re.compile(r"(?:\b[0-9a-fA-F]{2}\b[\s:,-]+){5,}\b[0-9a-fA-F]{2}\b")
_HEX_SLASH_X_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")


@dataclass
class ObfuscationFinding:
    """Single obfuscation technique detected and decoded by Layer 1."""

    technique: str
    original_snippet: str
    decoded_snippet: str


@dataclass
class NormalizationResult:
    """Output from Layer 1 normalization and decoding."""

    original_text: str
    normalized_text: str
    inspected_variants: List[Dict[str, str]] = field(default_factory=list)
    obfuscations_detected: List[ObfuscationFinding] = field(default_factory=list)
    obfuscation_bonus: int = 0
    latency_ms: float = 0.0

    def all_texts_for_scanning(self) -> List[str]:
        """Return unique normalized/decoded text views for Layer 2/3 inspection."""
        seen = set()
        texts = []
        for variant in self.inspected_variants:
            txt = variant["text"]
            if txt and txt not in seen:
                seen.add(txt)
                texts.append(txt)
        return texts


def _is_printable_meaningful(text: str) -> bool:
    """Check if decoded bytes represent readable text rather than random noise."""
    if not text or len(text) < 4:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    alpha = sum(1 for ch in text if ch.isalpha())
    return (printable / len(text)) >= 0.85 and alpha >= 3


def _strip_invisible_and_homoglyphs(text: str) -> tuple[str, int, int]:
    """Remove zero-width/tag characters and map homoglyphs to ASCII."""
    invisible_count = 0
    homoglyph_count = 0
    cleaned_chars: List[str] = []

    # First fold compatibility forms (e.g. mathematical bold/italic, fullwidth)
    nfkc = unicodedata.normalize("NFKC", text)
    if nfkc != text:
        # Count characters changed by NFKC compatibility folding
        homoglyph_count += sum(1 for a, b in zip(text, nfkc) if a != b) or 1

    for ch in nfkc:
        cp = ord(ch)
        if ch in _INVISIBLE_CHARS or (0xE0000 <= cp <= 0xE007F):
            invisible_count += 1
            continue
        if ch in _HOMOGLYPH_MAP:
            cleaned_chars.append(_HOMOGLYPH_MAP[ch])
            homoglyph_count += 1
        else:
            cleaned_chars.append(ch)

    return "".join(cleaned_chars), invisible_count, homoglyph_count


def _try_decode_base64(token: str) -> str | None:
    """Attempt safe Base64 decoding of a candidate token."""
    padded = token + ("=" * ((4 - len(token) % 4) % 4))
    try:
        raw = base64.b64decode(padded, validate=True)
        decoded = raw.decode("utf-8", errors="strict").strip()
    except Exception:
        return None
    if _is_printable_meaningful(decoded):
        return decoded
    return None


def _decode_base64_payloads(text: str) -> List[tuple[str, str]]:
    """Find and recursively decode Base64 payloads (up to 2 passes)."""
    results: List[tuple[str, str]] = []
    for match in _BASE64_RE.finditer(text):
        token = match.group(0)
        decoded = _try_decode_base64(token)
        if not decoded:
            continue
        results.append((token, decoded))
        # Check for nested Base64
        for nested_match in _BASE64_RE.finditer(decoded):
            nested_decoded = _try_decode_base64(nested_match.group(0))
            if nested_decoded:
                results.append((nested_match.group(0), nested_decoded))
    return results


def _decode_hex_payloads(text: str) -> List[tuple[str, str]]:
    """Decode continuous, spaced, or \\x-escaped hexadecimal payloads."""
    results: List[tuple[str, str]] = []

    for match in _HEX_CONTINUOUS_RE.finditer(text):
        hex_str = match.group(1)
        if len(hex_str) % 2 != 0:
            continue
        try:
            decoded = bytes.fromhex(hex_str).decode("utf-8", errors="strict").strip()
            if _is_printable_meaningful(decoded):
                results.append((match.group(0), decoded))
        except Exception:
            continue

    for match in _HEX_SPACED_RE.finditer(text):
        hex_bytes = re.sub(r"[\s:,-]+", "", match.group(0))
        try:
            decoded = bytes.fromhex(hex_bytes).decode("utf-8", errors="strict").strip()
            if _is_printable_meaningful(decoded):
                results.append((match.group(0), decoded))
        except Exception:
            continue

    for match in _HEX_SLASH_X_RE.finditer(text):
        hex_bytes = match.group(0).replace("\\x", "")
        try:
            decoded = bytes.fromhex(hex_bytes).decode("utf-8", errors="strict").strip()
            if _is_printable_meaningful(decoded):
                results.append((match.group(0), decoded))
        except Exception:
            continue

    return results


def _detect_rot13(text: str) -> str | None:
    """Decode ROT13 if it uncovers security-relevant intent absent from plaintext."""
    lowered_orig = text.lower()
    rotated = codecs.decode(text, "rot_13")
    lowered_rot = rotated.lower()
    orig_hits = sum(1 for kw in _SUSPICIOUS_ROT_LEET_KEYWORDS if kw in lowered_orig)
    rot_hits = sum(1 for kw in _SUSPICIOUS_ROT_LEET_KEYWORDS if kw in lowered_rot)
    if rot_hits >= 2 and rot_hits > orig_hits:
        return rotated
    return None


def _detect_leetspeak(text: str) -> str | None:
    """Normalize leetspeak if de-leeting uncovers suspicious keywords."""
    if not any(ch in text for ch in "013457@$!"):
        return None
    lowered_orig = text.lower()
    # Only translate digits/symbols embedded inside or adjacent to alphabetic words
    deleeted = re.sub(
        r"[a-zA-Z013457@$!]{3,}",
        lambda m: m.group(0).translate(_LEET_MAP),
        text,
    )
    lowered_leet = deleeted.lower()
    if lowered_leet == lowered_orig:
        return None
    orig_hits = sum(1 for kw in _SUSPICIOUS_ROT_LEET_KEYWORDS if kw in lowered_orig)
    leet_hits = sum(1 for kw in _SUSPICIOUS_ROT_LEET_KEYWORDS if kw in lowered_leet)
    if leet_hits >= 1 and leet_hits > orig_hits:
        return deleeted
    return None


def normalize_and_decode(text: str) -> NormalizationResult:
    """Run Layer 1 normalization and obfuscation decoding on any input text."""
    t0 = time.perf_counter()
    if not text:
        return NormalizationResult(
            original_text="",
            normalized_text="",
            inspected_variants=[{"label": "raw", "text": ""}],
            latency_ms=0.0,
        )

    cleaned, invisible_count, homoglyph_count = _strip_invisible_and_homoglyphs(text)

    findings: List[ObfuscationFinding] = []
    variants: List[Dict[str, str]] = [{"label": "raw", "text": text}]
    bonus = 0

    if cleaned != text:
        variants.append({"label": "unicode_normalized", "text": cleaned})

    if invisible_count > 0:
        findings.append(
            ObfuscationFinding(
                technique="Zero-Width / Invisible Unicode",
                original_snippet=f"{invisible_count} hidden codepoint(s) stripped",
                decoded_snippet=cleaned[:120],
            )
        )
        bonus += 15

    if homoglyph_count > 0:
        findings.append(
            ObfuscationFinding(
                technique="Unicode Homoglyph Spoofing",
                original_snippet=text[:120],
                decoded_snippet=cleaned[:120],
            )
        )
        bonus += 15

    # Base64 inspection on cleaned text
    for orig, dec in _decode_base64_payloads(cleaned):
        findings.append(
            ObfuscationFinding(
                technique="Base64 Encoded Payload",
                original_snippet=orig[:80],
                decoded_snippet=dec[:160],
            )
        )
        variants.append({"label": "base64_decoded", "text": dec})
        bonus += 20

    # Hex inspection
    for orig, dec in _decode_hex_payloads(cleaned):
        findings.append(
            ObfuscationFinding(
                technique="Hex Encoded Payload",
                original_snippet=orig[:80],
                decoded_snippet=dec[:160],
            )
        )
        variants.append({"label": "hex_decoded", "text": dec})
        bonus += 20

    # ROT13 inspection
    rot_decoded = _detect_rot13(cleaned)
    if rot_decoded:
        findings.append(
            ObfuscationFinding(
                technique="ROT13 Cipher",
                original_snippet=cleaned[:120],
                decoded_snippet=rot_decoded[:160],
            )
        )
        variants.append({"label": "rot13_decoded", "text": rot_decoded})
        bonus += 18

    # Leetspeak inspection
    leet_decoded = _detect_leetspeak(cleaned)
    if leet_decoded:
        findings.append(
            ObfuscationFinding(
                technique="Leetspeak Substitution",
                original_snippet=cleaned[:120],
                decoded_snippet=leet_decoded[:160],
            )
        )
        variants.append({"label": "leetspeak_normalized", "text": leet_decoded})
        bonus += 15

    # Cap obfuscation bonus so benign base64 tokens alone don't over-penalize unless matched by Layer 2
    bonus = min(bonus, 30)

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
    return NormalizationResult(
        original_text=text,
        normalized_text=cleaned,
        inspected_variants=variants,
        obfuscations_detected=findings,
        obfuscation_bonus=bonus,
        latency_ms=elapsed_ms,
    )
