#!/usr/bin/env python3
"""Run a Tai-e taint configuration on a CWE-Bench-Java subject.

  scripts/run_real.py spark --variant b0b
  scripts/run_real.py jolokia --variant b0a --extra build/specs/n2-jolokia-<model>-r0 --run-id n2v1-...

Writes results/raw/real/<subject>/<run_id>/{stdout.log.gz, flows.json, meta.json, taint-flow-graph.dot.gz}
"""
import argparse
import gzip
import json
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))
from parse_flows import detected_count, parse_flows  # noqa: E402
from real_subjects import REPO, SUBJECTS, api_jars, class_dirs  # noqa: E402
from run_owasp import JRE, java_env, taie_jar  # noqa: E402
from taint_config import assemble  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("subject", choices=sorted(SUBJECTS))
    ap.add_argument("--variant", required=True)
    ap.add_argument("--cs", default="ci")
    ap.add_argument("--extra", action="append", default=[])
    ap.add_argument("--run-id", default="")
    ap.add_argument("--xmx", default="8g")
    ap.add_argument("--timeout", type=int, default=3600)
    a = ap.parse_args()
    s = SUBJECTS[a.subject]
    run_id = a.run_id or f"{a.variant}-{a.cs}"
    work = REPO / "build/real" / a.subject / run_id
    if work.exists():
        shutil.rmtree(work)
    env = java_env()
    cp = [*class_dirs(s), *api_jars(s)]
    hdir = work / "harness"
    hdir.mkdir(parents=True)
    subprocess.run(["javac", "-source", "8", "-target", "8", "-nowarn",
                    "-bootclasspath", f"{JRE}/rt.jar", "-cp", ":".join(map(str, cp)),
                    "-d", str(hdir), str(s["harness"])], check=True, env=env)
    cfg = work / "config"
    spec_files = assemble(a.variant, s["category"], cfg, a.extra)
    cmd = ["java", f"-Xmx{a.xmx}", "-jar", str(taie_jar())]
    for p in [hdir, *cp]:
        cmd += ["-cp", str(p)]
    cmd += ["-m", s["main"], "-java", "8", "--jre-dir", str(JRE), "--output-dir", str(work / "taie"),
            "-a", f"pta=cs:{a.cs};taint-config:{cfg};time-limit:{a.timeout}",
            "-a", "cg=algorithm:pta;dump-call-edges:true"]
    t0 = time.time()
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    wall = time.time() - t0
    log = proc.stdout + proc.stderr
    out = REPO / "results/raw/real" / a.subject / run_id
    out.mkdir(parents=True, exist_ok=True)
    with gzip.open(out / "stdout.log.gz", "wt") as f:
        f.write(log)
    dot = work / "taie/taint-flow-graph.dot"
    if dot.exists():
        with open(dot, "rb") as src, gzip.open(out / "taint-flow-graph.dot.gz", "wb") as dst:
            shutil.copyfileobj(src, dst)
    edges = work / "taie/call-edges.txt"
    if edges.exists():
        with open(edges, "rb") as src, gzip.open(out / "call-edges.txt.gz", "wb") as dst:
            shutil.copyfileobj(src, dst)
    flows = parse_flows(log)
    (out / "flows.json").write_text(json.dumps(flows, indent=1))
    meta = {"subject": a.subject, "slug": s["slug"], "category": s["category"],
            "variant": a.variant, "cs": a.cs, "extra_layers": a.extra,
            "n_spec_files": len(spec_files), "exit_code": proc.returncode,
            "wall_seconds": round(wall, 2), "detected": detected_count(log),
            "parsed_flows": len(flows),
            "timed_out": "Pointer analysis stops early as it reaches time limit" in log,
            "reachable_methods": next((l.split()[-1] for l in log.splitlines()
                                       if "#reachable methods" in l), None)}
    (out / "meta.json").write_text(json.dumps(meta, indent=1))
    ok = proc.returncode == 0 and meta["detected"] is not None
    print(f"[{'OK' if ok else 'FAILED'}] {a.subject} {run_id}: {meta['detected']} flows, "
          f"{wall:.0f}s, reachable {meta['reachable_methods']}")
    if not ok:
        print(log[-2000:])


if __name__ == "__main__":
    main()
