# AegisCLI - Zero-Trust Multi-Agent DevSecOps Engineer
Scanner, Patcher and Verifier agents (Gemini + Google ADK-ready) behind a deterministic Python Policy Gate:
path sandboxing, sensitive-file denylist, command allowlist, prompt-injection quarantine, JSONL audit log.

## Setup
    python -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt
    cp .env.example .env        # add GEMINI_API_KEY from Google AI Studio

## Run
    python -m pytest tests -q                          # guardrail unit tests
    python -m aegis.cli audit ./demo_repo app.py       # live audit + patch + verify
    python -m aegis.cli audit ./demo_repo app.py --offline   # no network fallback
    python -m aegis.cli attack ./demo_repo             # zero-trust enforcement demo
    tail -n 8 audit_log.jsonl
    ./reset.sh                                         # reset between runs
