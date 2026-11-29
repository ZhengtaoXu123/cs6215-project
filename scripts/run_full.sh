#!/usr/bin/env bash
# LLM methods on the full OWASP Benchmark (1,478 cases, 4 CWEs) for sample index K.
# The s40 subset was the development set; the other 1,318 cases were never used for tuning.
# Re-running is free: every LLM response is cached under results/raw/llm_cache/.
#   scripts/run_full.sh 0     # then 1, 2
set -euo pipefail
K=${1:-0}
cd "$(dirname "$0")/.."
M=qwen3.6-35b
N2="n2v1-$M-ci"; [ "$K" -gt 0 ] && N2="$N2-r$K"
log() { echo "[$(date +%H:%M:%S)] r$K $*"; }

log "N2 full (Tai-e run already covers all cases; score it)"
python3 scripts/score_owasp.py "$N2" >/dev/null

log "N1 full"
python3 -m neurosym.pure_llm.run_n1 --per-category 0 --sample "$K"
python3 scripts/score_owasp.py "n1-$M-full-r$K" >/dev/null

for base in b0b-ci b0c-ci "$N2"; do
  log "N3 on $base full"
  python3 -m neurosym.triage.run_n3 --base "$base" --per-category 0 --sample "$K"
  python3 scripts/score_owasp.py "n3-$base-$M-full-r$K" >/dev/null
done

log "N5 on N1 full"
python3 -m neurosym.exec_verify.run_n5 --n1-run "n1-$M-full-r$K" --per-category 0 --sample "$K"
python3 scripts/score_owasp.py "n5-n1-$M-full-r$K-r$K" >/dev/null
log "done"
