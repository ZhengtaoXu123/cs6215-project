#!/usr/bin/env bash
# LLM methods on the full OWASP Benchmark (1,478 cases, 4 CWEs), sample 0 only.
# The s40 subset was the development set; the other 1,318 cases were never used for tuning.
# Re-running is free: every LLM response is cached under results/raw/llm_cache/.
set -euo pipefail
cd "$(dirname "$0")/.."
M=qwen3.6-35b
log() { echo "[$(date +%H:%M:%S)] $*"; }

log "N1 full"
python3 -m neurosym.pure_llm.run_n1 --per-category 0 --sample 0
python3 scripts/score_owasp.py "n1-$M-full-r0" >/dev/null

for base in b0b-ci b0c-ci "n2v1-$M-ci"; do
  log "N3 on $base full"
  python3 -m neurosym.triage.run_n3 --base "$base" --per-category 0 --sample 0
  python3 scripts/score_owasp.py "n3-$base-$M-full-r0" >/dev/null
done

log "N5 on N1 full"
python3 -m neurosym.exec_verify.run_n5 --n1-run "n1-$M-full-r0" --per-category 0 --sample 0
python3 scripts/score_owasp.py "n5-n1-$M-full-r0-r0" >/dev/null
log "done"
