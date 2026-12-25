#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PY="${ROOT_DIR}/.venv/bin/python"
PYTEST="${ROOT_DIR}/.venv/bin/pytest"
FLAKE8="${ROOT_DIR}/.venv/bin/flake8"

if [ ! -x "$PY" ]; then
  echo "[FAIL] .venv not found. Fix: python3.12 -m venv .venv && uv pip install -r requirements.txt pytest pytest-asyncio pytest-cov flake8"
  exit 1
fi

echo "==> [1/4] Secret hygiene scan (ensuring no real keys in git-tracked files)"
if git ls-files | xargs grep -nE '(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk_live_[A-Za-z0-9]{20,})' 2>/dev/null | grep -vE '(tests/|evals/|README\.md|pii_secret_scanner\.py|security\.py|knowledge_base\.py|check_all\.sh)'; then
  echo "[FAIL] Potential real secret detected in tracked source file. Remove it and use .env instead."
  exit 1
fi
echo "    OK: zero real secrets found in tracked source files."

echo "==> [2/4] Flake8 static lint"
"$FLAKE8" src/ tests/ evals/
echo "    OK: flake8 clean."

echo "==> [3/4] Pytest unit, integration, resilience & Preflight suite"
"$PYTEST" -q
echo "    OK: pytest passed."

echo "==> [4/4] AI, Hybrid RAG Recall@K & OWASP LLM01 Prompt-Injection Eval Suite"
PYTHONPATH=src "$PY" evals/run_evals.py
echo "    OK: all AI & security eval gates passed."
