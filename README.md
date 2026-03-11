# CekAman

```text
   ______     __          ___                      
  / ____/__  / /______ _ /   |  ____ ___  ____ _  
 / /   / _ \/ //_/ __ `// /| | / __ `__ \/ __ `/  
/ /___/  __/ ,< / /_/ // ___ |/ / / / / / /_/ /   
\____/\___/_/|_|\__,_//_/  |_/_/ /_/ /_/\__,_/    

Indonesian scam-risk triage for text, links, and screenshots.
```

CekAman is a local-first fraud detection prototype for Indonesian-language scam patterns.
It combines deterministic heuristics with optional Ollama-based enrichment, then returns an explainable risk decision (`AMAN`, `MENCURIGAKAN`, `PENIPUAN`).

## Highlights

- FastAPI backend with `POST /scan` (`multipart/form-data`).
- Multi-signal analysis pipeline:
  - Text classification (heuristic + optional Ollama).
  - Static link/domain inspection (no active clicking).
  - Screenshot/OCR signal extraction with fallback behavior.
- Explainable output:
  - risk score + risk level
  - scam categories
  - warning points and actionable advice
- Frontend demo (`frontend/index.html`) for end-user interaction.

## Supported Scam Categories

- Bank/OTP phishing
- Fake prize/lottery
- Government impersonation
- Investment scam
- Person impersonation
- Job scam
- Loan/debt scam
- Delivery/package scam
- Marketplace transaction scam
- Account takeover

## Flow Diagram

```text
User Input (text/source/image)
            |
            v
      POST /scan (FastAPI)
            |
            +--> Image Agent --> OCR Agent --> OCR Service --> image_result
            |
            +--> Text Agent  --> heuristic + optional Ollama --> text_result
            |
            +--> Link Agent  --> static URL/domain checks --> link_result
            |
            v
   Rule Aggregator (risk score + summary + advice)
            |
            +--> Optional Ollama Aggregator Patch
            |
            v
      Final ScanResponse JSON
```

## Architecture Diagram

```text
+--------------------------- Frontend ---------------------------+
| frontend/index.html                                             |
| - collect message/image/source                                  |
| - call backend /scan                                            |
| - render risk, warnings, advice                                 |
+-------------------------------+--------------------------------+
                                |
                                v
+--------------------------- Backend API -------------------------+
| backend/app/main.py (FastAPI app + orchestration)              |
+-------------------------------+--------------------------------+
                                |
      +-------------------------+-------------------------+
      v                         v                         v
+-------------+         +---------------+         +---------------+
| Text Agent  |         | Image Agent   |         | Link Agent     |
| heuristics  |         | OCR wrapper   |         | static checks   |
| + Ollama    |         | + enrichment  |         | domain signals  |
+------+------+         +-------+-------+         +-------+-------+
       |                        |                         |
       v                        v                         v
+--------------+        +---------------+        +-----------------+
| Ollama Client|        | OCR Service   |        | Link Findings   |
| + guard/cb   |        | (tesseract /  |        | (no live browse)|
|              |        |  ocrmac)      |        |                 |
+------+-------+        +-------+-------+        +--------+--------+
       \                        |                        /
        \_______________________|_______________________/
                                v
                     +-----------------------+
                     | Aggregator            |
                     | risk score + guidance |
                     +-----------+-----------+
                                 |
                                 v
                         ScanResponse (JSON)
```

## API Contract

### `POST /scan`

Content type: `multipart/form-data`

Fields:
- `message` (string, optional)
- `source` (string, optional, default `website`)
- `image` (file, optional)

Example:

```bash
curl -X POST "http://localhost:8000/scan" \
  -F 'message=BCA: akun Anda dibatasi. Verifikasi sekarang di http://bca-verifikasi-login.com dan masukkan OTP Anda.' \
  -F 'source=sms'
```

Response shape (simplified):

```json
{
  "risk_level": "AMAN|MENCURIGAKAN|PENIPUAN",
  "risk_score": 0,
  "aggregation_method": "rules|ollama+rules",
  "scam_category": [],
  "summary": "",
  "warning_points": [{ "title": "", "detail": "" }],
  "advice": [{ "label": "", "detail": "" }],
  "text_analysis": {},
  "image_analysis": {},
  "link_analysis": {},
  "whois_analysis": {}
}
```

## Local Setup

### 1) Backend

```bash
cd /Users/welly/cekaman
python3 -m venv backend/.venv
source backend/.venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cd backend
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Backend endpoints:
- `http://localhost:8000/`
- `http://localhost:8000/docs`

### 2) Frontend

```bash
cd /Users/welly/cekaman/frontend
python3 -m http.server 5500
```

Open:
- `http://localhost:5500`

## Environment Variables

Copy `.env.example` to `.env` and adjust values.

| Variable | Default | Description |
|---|---|---|
| `APP_ENV` | `development` | Runtime environment label |
| `LOG_LEVEL` | `INFO` | Logging verbosity |
| `ENABLE_OLLAMA` | `false` | Enable optional LLM enrichment |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama endpoint |
| `OLLAMA_MODEL` | `qwen3.5:9b` | Model used for classify + aggregate |
| `OLLAMA_CONNECT_TIMEOUT_SECONDS` | `5` | Connect timeout |
| `OLLAMA_TIMEOUT_SECONDS` | `45` | Read timeout |
| `OLLAMA_MAX_INPUT_CHARS` | `1600` | Input trimming limit |
| `OLLAMA_NUM_PREDICT` | `256` | Max output tokens |
| `OLLAMA_TEMPERATURE` | `0.1` | Sampling temperature |
| `OLLAMA_THINK` | `false` | Include/exclude think channel |
| `OLLAMA_FAILURE_THRESHOLD` | `2` | Failures before cooldown |
| `OLLAMA_COOLDOWN_SECONDS` | `300` | Cooldown duration |

## Testing

```bash
cd /Users/welly/cekaman/backend
source .venv/bin/activate
pytest -q
```

Current test scope includes:
- `/scan` endpoint behavior and category detection
- Ollama parser and fallback extraction robustness
- LLM aggregation guardrails
- OCR enrichment and fallback behavior
- Ollama circuit-breaker cooldown logic

## Safety Principles

- Static analysis only for URLs (no automatic hostile-link browsing).
- Fallback to heuristics when LLM path fails.
- Conservative handling for uncertain image-only inputs.
- Output is risk triage, not legal or financial certainty.

## Open Source Docs

- [CONTRIBUTING.md](CONTRIBUTING.md)
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- [SECURITY.md](SECURITY.md)
- [LICENSE](LICENSE)

## Project Planning Artifacts

- `.planning/codebase/` for stack/architecture/testing/concerns map.
- `.planning/phases/01-open-source-readiness/01-01-PLAN.md` for current documentation phase plan.

---

If you find a false positive/negative sample, open an issue with:
- input text (sanitized)
- source type
- expected vs actual risk result
- backend log snippet around the scan event
