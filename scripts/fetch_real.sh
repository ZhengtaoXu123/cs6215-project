#!/usr/bin/env bash
# Fetch and build the three real subjects (buggy versions from CWE-Bench-Java) at the exact
# commits used in the study. Idempotent. Needs git, Maven, JDK 17 (source env.sh first) and the
# JRE 1.8 library fetched by scripts/setup.sh.
#
#   scripts/fetch_real.sh
set -euo pipefail
cd "$(dirname "$0")/.."
source env.sh

fetch() {   # slug url sha
  local dir="subjects/real/$1"
  if [[ "$(git -C "$dir" rev-parse HEAD 2>/dev/null)" != "$3" ]]; then
    rm -rf "$dir"; mkdir -p "$dir"
    git -C "$dir" init -q
    git -C "$dir" remote add origin "$2"
    git -C "$dir" fetch -q --depth 1 origin "$3"
    git -C "$dir" checkout -q FETCH_HEAD
  fi
  echo "$1 @ $3"
}

fetch perwendel__spark_CVE-2016-9177_2.5.1   https://github.com/perwendel/spark.git ce57dfb949ed183405f75dee8cf3262b45c9b3b5
fetch perwendel__spark_CVE-2018-9159_2.7.1   https://github.com/perwendel/spark.git 5316c0d0f057daaf556c3907c20df975f7bf8a8a
fetch rhuss__jolokia_CVE-2018-1000129_1.4.0  https://github.com/rhuss/jolokia.git   10727cab59a8fc2ae053bec6b2f26f48f1c4245c

# CWE-Bench-Java (CVE metadata and fix patches), pinned
if [[ ! -d subjects/cwe-bench-java/.git ]]; then
  git clone -q https://github.com/iris-sast/cwe-bench-java.git subjects/cwe-bench-java
fi
git -C subjects/cwe-bench-java checkout -q afe0ebd0adc237abb46255f9cd479b1d71819136

python3 scripts/build_real.py perwendel__spark_CVE-2016-9177_2.5.1
python3 scripts/build_real.py perwendel__spark_CVE-2018-9159_2.7.1
python3 scripts/build_real.py rhuss__jolokia_CVE-2018-1000129_1.4.0 --module agent/core
python3 scripts/build_real.py rhuss__jolokia_CVE-2018-1000129_1.4.0 --module agent/jvm
echo "done"
