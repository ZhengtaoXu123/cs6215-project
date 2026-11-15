#!/usr/bin/env bash
# Run Tai-e taint analysis.
# Usage: run_taie.sh <out_dir> <config_dir> <cs> <main_class> <cp>... 
#   cs: Tai-e context sensitivity, e.g. ci, 2-obj, 2-type
# Env: TAIE_PTA_EXTRA  extra pta options, e.g. "only-app:true;"
#      TAIE_XMX (default 8g), TAIE_TIMEOUT seconds (default 1800)
set -euo pipefail
source "$(dirname "$0")/../env.sh"
out="$1"; cfg="$2"; cs="$3"; main="$4"; shift 4
cps=(); for p in "$@"; do cps+=(-cp "$p"); done
mkdir -p "$out"
start=$(date +%s)
java -Xmx${TAIE_XMX:-8g} -jar "$TAIE_JAR" "${cps[@]}" -m "$main" -java 8 \
  --jre-dir "$REPO_ROOT/tools/tai-e/java-benchmarks/JREs/jre1.8" \
  --output-dir "$out" \
  -a "pta=cs:$cs;taint-config:$cfg;time-limit:${TAIE_TIMEOUT:-1800};${TAIE_PTA_EXTRA:-}" \
  > "$out/stdout.log" 2>&1 || echo "tai-e exited with $?" >&2
echo "$(( $(date +%s) - start ))" > "$out/wall_seconds.txt"
grep -E "^Detected [0-9]+ taint flow" "$out/stdout.log" || echo "no taint summary (see $out/stdout.log)"
