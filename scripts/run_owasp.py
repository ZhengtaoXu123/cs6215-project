#!/usr/bin/env python3
"""Run a Tai-e taint configuration on OWASP Benchmark, one Tai-e run per category.

For each category: generate a harness calling only that category's test cases,
assemble the category's taint config, run Tai-e, and store
  results/raw/owasp/<run_id>/<category>/
    stdout.log.gz   full Tai-e output
    flows.json      parsed TaintFlow records
    meta.json       config, timing, counts
    taint-flow-graph.dot.gz (input for flow triage)

Examples:
  scripts/run_owasp.py --variant b0b --cs ci
  scripts/run_owasp.py --variant b0b --cs ci --tests BenchmarkTest00001,BenchmarkTest00008 --tag smoke
"""
import argparse
import gzip
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from gen_owasp_harness import load_cases, render  # noqa: E402
from parse_flows import detected_count, parse_flows  # noqa: E402
from taint_config import CATEGORIES, assemble  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
BENCH = REPO / "subjects/BenchmarkJava"
EXPECTED = BENCH / "expectedresults-1.2.csv"
# Only the servlet API jar: third-party implementation jars blow up the
# pointer analysis (see README, "Notes on scaling").
API_JARS = [BENCH / "target/deps-provided/javaee-api-8.0.1.jar"]
JRE = REPO / "tools/tai-e/java-benchmarks/JREs/jre1.8"


def java_env():
    env = dict(os.environ)
    java_home = env.get("JAVA_HOME_17", "/opt/homebrew/opt/openjdk@17")
    env["JAVA_HOME"] = java_home
    env["PATH"] = f"{java_home}/bin:" + env["PATH"]
    return env


def taie_jar():
    jars = sorted((REPO / "tools/tai-e/build").glob("tai-e-all-*.jar"))
    if not jars:
        raise SystemExit("Tai-e jar not built; run scripts/setup.sh")
    return jars[-1]


def run_category(args, category, cases, work, out):
    env = java_env()
    hdir = work / "harness"
    (hdir / "classes").mkdir(parents=True, exist_ok=True)
    (hdir / "OwaspHarness.java").write_text(render(cases))
    cp = ":".join(str(p) for p in [BENCH / "target/classes", *API_JARS])
    subprocess.run(
        ["javac", "--release", "8", "-nowarn", "-cp", cp, "-d", str(hdir / "classes"),
         str(hdir / "OwaspHarness.java")],
        check=True, env=env, stderr=subprocess.DEVNULL,
    )
    cfg = work / "config"
    spec_files = assemble(args.variant, category, cfg, args.extra)

    taie_out = work / "taie"
    cmd = ["java", f"-Xmx{args.xmx}", "-jar", str(taie_jar())]
    for p in [hdir / "classes", BENCH / "target/classes", *API_JARS]:
        cmd += ["-cp", str(p)]
    cmd += ["-m", "OwaspHarness", "-java", "8", "--jre-dir", str(JRE),
            "--output-dir", str(taie_out),
            "-a", f"pta=cs:{args.cs};taint-config:{cfg};time-limit:{args.timeout};{args.pta_extra}"]
    t0 = time.time()
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    wall = time.time() - t0
    log = proc.stdout + proc.stderr

    out.mkdir(parents=True, exist_ok=True)
    with gzip.open(out / "stdout.log.gz", "wt") as f:
        f.write(log)
    dot = taie_out / "taint-flow-graph.dot"
    if dot.exists():
        with open(dot, "rb") as src, gzip.open(out / "taint-flow-graph.dot.gz", "wb") as dst:
            shutil.copyfileobj(src, dst)
    flows = parse_flows(log)
    (out / "flows.json").write_text(json.dumps(flows, indent=1))
    meta = {
        "variant": args.variant, "cs": args.cs, "category": category,
        "extra_layers": args.extra, "pta_extra": args.pta_extra,
        "n_cases": len(cases), "cases": [c[0] for c in cases],
        "n_spec_files": len(spec_files),
        "exit_code": proc.returncode, "wall_seconds": round(wall, 2),
        "detected": detected_count(log), "parsed_flows": len(flows),
        "timed_out": "Pointer analysis stops early as it reaches time limit" in log,
    }
    (out / "meta.json").write_text(json.dumps(meta, indent=1))
    status = "OK" if proc.returncode == 0 and meta["detected"] is not None else "FAILED"
    print(f"  [{status}] {category}: {len(cases)} cases, {meta['detected']} flows, {wall:.0f}s")
    return meta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--variant", required=True, help="b0a | b0b")
    ap.add_argument("--cs", default="ci", help="Tai-e context sensitivity: ci, 2-obj, 2-type, ...")
    ap.add_argument("--categories", default=",".join(CATEGORIES))
    ap.add_argument("--tests", default="", help="comma-separated subset of test names")
    ap.add_argument("--extra", action="append", default=[], help="extra spec layer dir")
    ap.add_argument("--tag", default="", help="suffix for run_id, e.g. smoke")
    ap.add_argument("--run-id", default="", help="override the run id entirely")
    ap.add_argument("--xmx", default="8g")
    ap.add_argument("--timeout", type=int, default=3600, help="Tai-e time-limit (s)")
    ap.add_argument("--pta-extra", default="")
    a = ap.parse_args()

    run_id = a.run_id or (f"{a.variant}-{a.cs}" + (f"-{a.tag}" if a.tag else ""))
    tests = {t for t in a.tests.split(",") if t}
    print(f"run {run_id}")
    for cat in a.categories.split(","):
        cases = load_cases(EXPECTED, {cat}, tests, 0)
        if not cases:
            continue
        work = REPO / "build/owasp" / run_id / cat
        if work.exists():
            shutil.rmtree(work)
        out = REPO / "results/raw/owasp" / run_id / cat
        run_category(a, cat, cases, work, out)


if __name__ == "__main__":
    main()
