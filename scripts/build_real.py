#!/usr/bin/env python3
"""Build a CWE-Bench-Java subject for analysis (no JDK 8 needed).

Maven is used only to resolve dependencies; sources are compiled directly with
javac -source/-target 8 against the JDK 8 rt.jar shipped with Tai-e, so code
that uses JDK-8 internals (sun.reflect.*) still compiles under JDK 17.

  scripts/build_real.py perwendel__spark_CVE-2016-9177_2.5.1
  scripts/build_real.py rhuss__jolokia_CVE-2018-1000129_1.4.0 --module agent/core

Output under subjects/real/<slug>/_build/<module>/{classes, deps/*.jar, sources.txt}
"""
import argparse
import os
import pathlib
import shutil
import subprocess

REPO = pathlib.Path(__file__).resolve().parent.parent
JDK = os.environ.get("JAVA_HOME_17", "/opt/homebrew/opt/openjdk@17")
RT = REPO / "tools/tai-e/java-benchmarks/JREs/jre1.8"


def env():
    e = dict(os.environ)
    e["JAVA_HOME"] = JDK
    e["PATH"] = f"{JDK}/bin:" + e["PATH"]
    return e


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("slug")
    ap.add_argument("--module", default=".", help="module dir inside the repo")
    a = ap.parse_args()
    root = REPO / "subjects/real" / a.slug
    mod = (root / a.module).resolve()
    out = root / "_build" / a.module.replace("/", "_")
    if out.exists():
        shutil.rmtree(out)
    (out / "classes").mkdir(parents=True)
    # 1. dependencies (compile+runtime scope; provided APIs such as servlet-api included)
    subprocess.run(["mvn", "-q", "-B", "dependency:copy-dependencies", "-DincludeScope=provided",
                    f"-DoutputDirectory={out / 'deps'}", "-DexcludeTransitive=false"],
                   cwd=mod, env=env(), check=True)
    subprocess.run(["mvn", "-q", "-B", "dependency:copy-dependencies", "-DincludeScope=compile",
                    f"-DoutputDirectory={out / 'deps'}"], cwd=mod, env=env(), check=True)
    # 2. compile main sources only
    srcs = sorted(str(p) for p in (mod / "src/main/java").rglob("*.java"))
    (out / "sources.txt").write_text("\n".join(srcs) + "\n")
    cp = ":".join(str(p) for p in sorted((out / "deps").glob("*.jar")))
    boot = ":".join(str(RT / j) for j in ("rt.jar", "jce.jar", "jsse.jar"))
    p = subprocess.run([f"{JDK}/bin/javac", "-source", "8", "-target", "8", "-bootclasspath", boot,
                        "-nowarn", "-encoding", "UTF-8", "-proc:none", "-cp", cp,
                        "-d", str(out / "classes"), f"@{out / 'sources.txt'}"],
                       env=env(), capture_output=True, text=True)
    errs = [l for l in p.stderr.splitlines() if "error:" in l]
    n = sum(1 for _ in (out / "classes").rglob("*.class"))
    print(f"{a.slug} [{a.module}]: {len(srcs)} sources, {n} classes, "
          f"{len(list((out / 'deps').glob('*.jar')))} dep jars, javac exit {p.returncode}")
    if p.returncode:
        print("\n".join(errs[:15]))
    # also resources (Tai-e does not need them; slices executed in N5 may)
    res = mod / "src/main/resources"
    if res.exists():
        shutil.copytree(res, out / "classes", dirs_exist_ok=True)


if __name__ == "__main__":
    main()
