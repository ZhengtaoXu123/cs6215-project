#!/usr/bin/env bash
# N5 on real projects for repetition samples 1 and 2 (sample 0 was run in round 2).
# Bases: the N1-real run and the N4-real (N2 + triage) run of the same sample.
set -euo pipefail
cd "$(dirname "$0")/.."
M=qwen3.6-35b
for K in 1 2; do
  for subj in spark spark27 jolokia; do
    for base in "n1-$M-r$K" "n3-n2v1-$M-ci-r$K-$M-r$K"; do
      echo "[$(date +%T)] N5-real $subj base=$base sample=$K"
      python3 -m neurosym.exec_verify.run_n5_real "$subj" --base "$base" --sample "$K"
      python3 scripts/score_real.py "$subj" "n5-$base-r$K" >/dev/null
    done
  done
done
echo "[$(date +%T)] done"
