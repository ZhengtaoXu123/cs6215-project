#!/usr/bin/env bash
# One-shot environment setup (macOS/Homebrew or Linux with JDK 17 + Maven preinstalled).
# Idempotent: safe to re-run.
set -euo pipefail
cd "$(dirname "$0")/.."
source env.sh

command -v java >/dev/null || { echo "Need JDK 17 (macOS: brew install openjdk@17)"; exit 1; }
command -v mvn  >/dev/null || { echo "Need Maven (macOS: brew install maven)"; exit 1; }

echo "[1/4] submodules (Tai-e, BenchmarkJava)"
git submodule update --init --depth 1 tools/tai-e subjects/BenchmarkJava

echo "[2/4] JRE 1.8 library for Tai-e (sparse checkout, ~71MB instead of full java-benchmarks)"
JB=tools/tai-e/java-benchmarks
if [[ ! -f $JB/JREs/jre1.8/rt.jar ]]; then
  rm -rf "$JB"
  git clone -q --depth 1 --filter=blob:none --sparse https://github.com/pascal-lab/java-benchmarks.git "$JB"
  git -C "$JB" sparse-checkout set JREs/jre1.8
fi

echo "[3/4] build Tai-e fat jar"
[[ -f "$TAIE_JAR" ]] || (cd tools/tai-e && ./gradlew fatJar -q)

echo "[4/4] compile OWASP BenchmarkJava + collect dependency jars"
B=subjects/BenchmarkJava
(cd $B && mvn -B -q -DskipTests compile && \
  mvn -B -q dependency:copy-dependencies -DincludeScope=compile -DoutputDirectory=target/deps)
mkdir -p $B/target/deps-provided
cp ~/.m2/repository/javax/javaee-api/8.0.1/javaee-api-8.0.1.jar $B/target/deps-provided/ 2>/dev/null || \
  (cd $B && mvn -B -q dependency:copy -Dartifact=javax:javaee-api:8.0.1 -DoutputDirectory=target/deps-provided)

echo "done. Tai-e jar: $TAIE_JAR"
