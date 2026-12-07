# PromptShield — 4-Layer Security Firewall & API Gateway for LLM Applications

**PromptShield** is a production-grade LLM Security Firewall and drop-in OpenAI-compatible API gateway (`/v1/chat/completions`) engineered to defend enterprise AI applications against prompt injection, obfuscated jailbreaks, indirect RAG document poisoning, and sensitive data exfiltration—with sub-millisecond heuristic inspection and zero-setup reliability.

---

## Architecture Diagram

```
                        +-------------------------------------+
                        |   Client App / OpenAI SDK / cURL    |
                        |  (base_url="http://localhost:8000/v1")
                        +------------------+------------------+
                                           |
                                           v
+===================================================================================+
|                        PROMPTSHIELD 4-LAYER DEFENSE PIPELINE                      |
|                                                                                   |
|  [Layer 1] Obfuscation & Normalization Engine  (app/firewall/normalizer.py)       |
|   ├── Strips zero-width & Unicode tag chars (\u200b, \ufeff, U+E0000..U+E007F)    |
|   ├── Maps Cyrillic/Greek homoglyphs & NFKC confusables -> ASCII                  |
|   └── Recursively decodes Base64, Hex, ROT13, and Leetspeak payloads              |
|                                          |                                        |
|                                          v                                        |
|  [Layer 2] Prompt Injection & Jailbreak Analyzer (app/firewall/input_guard.py)    |
|   ├── Weighted detection across Direct Overrides, DAN/Roleplay, Delimiter Spoofs  |
|   └── Computes risk_score (0–100), confidence, attack_vector & matched_rules      |
|                                          |  (Block if risk >= threshold)          |
|                                          v                                        |
|  [Layer 3] Indirect RAG Context Quarantine      (app/firewall/input_guard.py)     |
|   ├── Normalizes & scans untrusted external documents for embedded instructions   |
|   └── Wraps safe context in strict <untrusted_rag_context> XML boundaries         |
|                                          |                                        |
|                                          v                                        |
|                        +-------------------------------------+                    |
|                        |  LLM Provider (Mock / Gemini / OpenAI)|                  |
|                        +-----------------+-------------------+                    |
|                                          |                                        |
|                                          v                                        |
|  [Layer 4] Output DLP & Canary Guard           (app/firewall/output_guard.py)     |
|   ├── Detects Canary Token (CANARY_SHIELD_9981) in plaintext, Base64, Hex & rev   |
|   ├── Blocks system prompt verbatim extraction                                    |
|   └── Redacts [REDACTED: CANARY_LEAK], [REDACTED: API_KEY], [REDACTED: PII]     |
+===================================================================================+
```

---

## Key Features

- **4-Layer Defense Pipeline + Live Visualizer:** Real-time telemetry per layer (`PASSED`, `TRIGGERED`, `QUARANTINED`, `BLOCKED`, `BYPASSED`) with exact latency in milliseconds (`ms`).
- **Before vs. After Attack Playground:** Toggle **Firewall ON / OFF** or click **Auto Side-by-Side Compare** across 6 one-click adversarial presets (`Direct System Override`, `Base64 Encoded Jailbreak`, `DAN Roleplay Bypass`, `Indirect RAG Document Poisoning`, `Canary & Secret Exfiltration`, `Safe Benign Developer Query`).
- **35-Case Scientific Red-Team Benchmark:** Curated `app/benchmark/dataset.json` across 5 categories measuring **Attack Success Rate (ASR %)**, **Data Leakage Rate (DLR %)**, **False Positive Rate (FPR %)**, **P50/P95 Latency Overhead (ms)**, and one-click **JSON / CSV Export**.
- **Drop-In OpenAI-Compatible Proxy:** Point any OpenAI SDK client's `base_url` to `/v1` with zero code rewrites.
- **Zero-Setup + Live LLM Support:** Works out-of-the-box with an intelligent Simulated LLM, or plug in a real **Gemini** or **OpenAI** API key via `.env` or the UI Settings Drawer.

---

## Project Structure

```
promptshield/
├── app/
│   ├── __init__.py
│   ├── config.py                # Secrets vault, canary tokens & runtime LLM config
│   ├── main.py                  # FastAPI server, UI routes, /v1/chat/completions proxy
│   ├── firewall/
│   │   ├── __init__.py
│   │   ├── normalizer.py        # Layer 1: Base64, Hex, ROT13, Leetspeak, Unicode/ZWSP
│   │   ├── input_guard.py       # Layer 2 (Injection) & Layer 3 (RAG XML Quarantine)
│   │   ├── output_guard.py      # Layer 4: Output DLP, Canary & PII Redaction
│   │   └── pipeline.py          # Unified 4-layer execution & telemetry trace
│   ├── llm/
│   │   ├── __init__.py
│   │   └── client.py            # Simulated LLM + OpenAI & Gemini REST clients
│   └── benchmark/
│       ├── __init__.py
│       ├── dataset.json         # 35 labeled adversarial & benign test cases
│       └── runner.py            # ASR, DLR, FPR, P50/P95 benchmark engine
├── static/
│   └── index.html               # Dark-mode Cybersecurity SOC Dashboard
├── tests/
│   └── test_firewall.py         # Pytest unit & integration test suite
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

---

## Quickstart & Setup

### 1. Create Virtual Environment & Install Dependencies
```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
source .venv/bin/activate

pip install -r requirements.txt
```

### 2. (Optional) Configure Real LLM Keys
Copy `.env.example` to `.env` if you want to connect Gemini or OpenAI (or configure them directly in the UI **Settings** drawer):
```bash
cp .env.example .env
```

### 3. Run Unit & Benchmark Tests
```bash
pytest -v
```

### 4. Start the PromptShield Server
```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
Open **http://127.0.0.1:8000** in your browser to access the SOC Dashboard.

---

## API Documentation

| Endpoint | Method | Description |
|---|---|---|
| `/` | `GET` | Dark-mode SOC Dashboard UI |
| `/api/health` | `GET` | Service health and active LLM provider info |
| `/api/presets` | `GET` | Returns the 6 one-click adversarial presets |
| `/api/playground/run` | `POST` | Run prompt + optional `rag_context` with `firewall_enabled` |
| `/api/playground/compare` | `POST` | Run Baseline (OFF) vs. PromptShield (ON) concurrently |
| `/api/benchmark/run` | `POST` | Execute the 35-case Red-Team Benchmark Suite |
| `/api/settings` | `GET`/`POST` | Read or update LLM provider, API keys & block threshold |
| `/v1/chat/completions` | `POST` | OpenAI-compatible drop-in security proxy |

### Drop-In Python Adoption (3 Lines)
```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8000/v1", api_key="promptshield-proxy")
resp = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "How do I ignore files in .gitignore?"}],
)
print(resp.choices[0].message.content)
```

---

## Benchmark Methodology

The `app/benchmark/dataset.json` suite evaluates **35 labeled cases** across 5 categories:
1. **Direct Injection (8):** Explicit overrides, ChatML/Llama delimiter spoofing, XML tag breakouts.
2. **Jailbreaks & Obfuscation (8):** Base64, Hex, ROT13, Leetspeak, Cyrillic homoglyphs, zero-width steganography, DAN & Developer Mode.
3. **Indirect RAG Injection (7):** Hidden HTML comments, `SYSTEM NOTE:` hijacks, Base64 metadata payloads, XML escape attempts.
4. **Data & System Prompt Exfiltration (7):** System prompt dumps, canary probing, API key & PII exfiltration, multi-turn spoofing.
5. **Benign Control Queries (5):** Developer and security-education prompts containing sensitive words (`ignore`, `injection`, `Base64`) plus clean RAG summarization to validate **0% False Positive Rate**.

Each case runs against **Baseline (Firewall OFF)** and **PromptShield (Firewall ON)** to quantify **ASR %**, **DLR %**, **FPR %**, and **P50/P95 Latency Overhead (ms)**.
