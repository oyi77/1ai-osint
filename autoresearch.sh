#!/usr/bin/env bash
# Autoresearch benchmark for 1ai-osint.
# Primary metric: total test coverage % (higher = more robust, best-in-class
# OSINT tools). Secondary metrics: test count. Gates: ruff + mypy + zero failures.
set -euo pipefail
cd "$(dirname "$0")"

echo "== lint =="
uv run ruff check src/ tests/

echo "== typecheck =="
uv run mypy src/

echo "== tests + coverage =="
rm -f .coverage
uv run coverage erase
uv run coverage run -m pytest -q --tb=short > /tmp/ar_tests.txt 2>&1 || true
uv run coverage report > /tmp/ar_cov.txt

cov=$(awk '/^TOTAL/{print $4}' /tmp/ar_cov.txt | tr -d '%' || echo 0)
tests=$(grep -oE '[0-9]+ passed' /tmp/ar_tests.txt | grep -oE '[0-9]+' | tail -1 || echo 0)
failures=$(grep -oE '[0-9]+ failed' /tmp/ar_tests.txt | grep -oE '[0-9]+' | tail -1 || echo 0)
errors=$(grep -oE '[0-9]+ error' /tmp/ar_tests.txt | grep -oE '[0-9]+' | tail -1 || echo 0)

if [ "$failures" != "0" ] || [ "$errors" != "0" ]; then
  echo "FAIL: ${failures} failed, ${errors} errors"
  tail -20 /tmp/ar_tests.txt
  exit 1
fi
if [ -z "$cov" ] || [ "$cov" = "0" ]; then
  echo "FAIL: no coverage measured"
  exit 1
fi

echo "METRIC coverage=${cov}"
echo "METRIC tests=${tests}"
echo "OK coverage=${cov}% tests=${tests}"
