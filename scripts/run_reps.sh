#!/usr/bin/env bash
# Repetitions of every LLM stage with sample index K (the LLM is not deterministic at
# temperature 0 on SoCLaaS, so sample 1, 2 measure run-to-run variance).
#
#   scripts/run_reps.sh 1      # then: scripts/run_reps.sh 2
# Re-running is free: every LLM response is cached under results/raw/llm_cache/.
set -euo pipefail
K=${1:?sample index}
cd "$(dirname "$0")/.."
M=qwen3.6-35b
S=40
log() { echo "[$(date +%H:%M:%S)] r$K $*"; }

# ---------------- OWASP (stratified s40 subset) ----------------
log "OWASP N1"
python3 -m neurosym.pure_llm.run_n1 --per-category $S --sample "$K"
python3 scripts/score_owasp.py "n1-$M-s$S-r$K" --per-category $S >/dev/null

log "OWASP N5 (on N1 r$K)"
python3 -m neurosym.exec_verify.run_n5 --n1-run "n1-$M-s$S-r$K" --per-category $S --sample "$K"
python3 scripts/score_owasp.py "n5-n1-$M-s$S-r$K-r$K" --per-category $S >/dev/null

log "OWASP N2 specs + Tai-e"
python3 -m neurosym.spec_infer.run_n2 --subject owasp --sample "$K" >/dev/null
python3 scripts/run_owasp.py --variant b0a --extra "build/specs/n2-owasp-$M-r$K" --run-id "n2v1-$M-ci-r$K"
python3 scripts/score_owasp.py "n2v1-$M-ci-r$K" --per-category $S >/dev/null

for base in b0b-ci b0c-ci "n2v1-$M-ci-r$K"; do
  log "OWASP N3 on $base"
  python3 -m neurosym.triage.run_n3 --base "$base" --per-category $S --sample "$K"
  python3 scripts/score_owasp.py "n3-$base-$M-s$S-r$K" --per-category $S >/dev/null
done

# ---------------- real projects ----------------
for subj in spark spark27 jolokia; do
  log "$subj N1-real"
  python3 -m neurosym.pure_llm.run_n1_real "$subj" --sample "$K"
  python3 scripts/score_real.py "$subj" "n1-$M-r$K" >/dev/null

  log "$subj N2 specs + Tai-e"
  python3 -m neurosym.spec_infer.run_n2 --subject "$subj" --sample "$K" >/dev/null
  python3 scripts/run_real.py "$subj" --variant b0a --extra "build/specs/n2-$subj-$M-r$K" \
      --run-id "n2v1-$M-ci-r$K"
  python3 scripts/score_real.py "$subj" "n2v1-$M-ci-r$K" >/dev/null

  bases=("n2v1-$M-ci-r$K")
  [ "$subj" != jolokia ] && bases+=(b0b-ci)     # B0b has no jolokia alarms
  for base in "${bases[@]}"; do
    log "$subj N3-real on $base"
    python3 -m neurosym.triage.run_n3_real "$subj" --base "$base" --sample "$K"
    python3 scripts/score_real.py "$subj" "n3-$base-$M-r$K" >/dev/null
  done
done
log "done"
