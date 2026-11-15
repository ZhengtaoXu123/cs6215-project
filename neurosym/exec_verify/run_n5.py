#!/usr/bin/env python3
"""N5: LLM detection + execution-checked slice witness.

Motivation (N1 error analysis): the pure LLM traces flows correctly but gets
concrete semantics wrong -- constant branch conditions, list indices after
remove(), string rewriting -- and then reports safe code as vulnerable.

For every case N1 reports as vulnerable:
 1. (LLM) extract a verbatim slice: Slice.run(request) returns what the sink receives.
 2. (symbolic) faithfulness check: every statement of the slice must occur
    verbatim (modulo whitespace) in the code the LLM was shown.
 3. (concrete) compile and execute the slice against a mock request whose
    untrusted inputs carry a CWE-specific marker (e.g. TNT9q;id for cmdi);
    the alarm is VERIFIED if the full marker reaches the sink value, REFUTED if not.
 4. Slices that fail to compile (after one repair turn), throw, time out, or are
    unfaithful are UNVERIFIED: the N1 verdict is kept.
N1 negatives stay negative (N5 can only remove N1 alarms).

  python3 -m neurosym.exec_verify.run_n5 --n1-run n1-qwen3.6-35b-s40-r0 --per-category 40
Output run id: n5-<n1 run>-r<sample>
"""
import argparse
import json
import re
import shutil
import subprocess
import time

from neurosym.context import owasp_context
from neurosym.cwe import CWE
from neurosym.llm_client import LLMClient, map_concurrent
from neurosym.owasp_io import CATEGORIES, REPO, cases_by_category, write_run
from neurosym import prompts

PROMPT = "n5_slice.v1"
JAVA_HOME = "/opt/homebrew/opt/openjdk@17"
BENCH = REPO / "subjects/BenchmarkJava/target"
RUNNER_SRC = REPO / "neurosym/exec_verify/java/SliceRunner.java"
BUILD = REPO / "build/n5"
MARKERS = {"cmdi": "TNT9q;id", "sqli": "TNT9q' OR 1=1", "pathtraver": "TNT9q/../x",
           "xss": "TNT9q<b>"}
# Attacker padding: the attacker picks the input, so a payload followed by filler
# survives code that only trims/rewrites the tail (substring(0, len-1), replace of
# the last chars). The alarm is verified if the payload (marker) itself survives.
PAD = "~~~~~~~~"
FAITH_MIN = 0.8
EXEC_TIMEOUT = 30


def classpath(extra=()):
    parts = [str(BENCH / "classes"), str(BENCH / "deps-provided/javaee-api-8.0.1.jar"),
             str(BENCH / "deps") + "/*", str(BUILD / "runner"), *map(str, extra)]
    return ":".join(parts)


def build_runner():
    out = BUILD / "runner"
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run([f"{JAVA_HOME}/bin/javac", "--release", "8", "-nowarn", "-cp", classpath(),
                    "-d", str(out), str(RUNNER_SRC)], check=True, stderr=subprocess.PIPE)
    shutil.copytree(RUNNER_SRC.parent / "resources", out, dirs_exist_ok=True)


# ---------------------------------------------------------------------------
# faithfulness (symbolic check that the slice is made of the program's own code)

_SKIP = re.compile(r"""^(
    [{}();]*$                                   # braces only
  | (import|package)\s                          # imports
  | public\s+class\s+Slice\b
  | return\b                                    # the harness return
  | (public|private|protected|static|final|\s)+[\w.<>\[\], ]+\s+\w+\s*\([^;]*\)\s*(throws\s+[\w.,\s]+)?\{?$   # method headers
  | //
)""", re.X)


_QUAL = re.compile(r"\b(?:[a-z_]\w*\.)+(?=[A-Z])")  # java.util.List -> List


def norm(line):
    """Whitespace- and package-qualification-insensitive statement text."""
    return re.sub(r"\s+", "", _QUAL.sub("", line))


def faithfulness(slice_src, shown_code):
    orig = {norm(re.sub(r"^\s*\d+\|\s?", "", l)) for l in shown_code.splitlines()}
    checked, missing = 0, []
    for l in slice_src.splitlines():
        s = l.strip()
        if not s or _SKIP.match(s):
            continue
        checked += 1
        if norm(s) not in orig:
            missing.append(s)
    return (1.0 if checked == 0 else (checked - len(missing)) / checked), checked, missing


# ---------------------------------------------------------------------------

def extract_java(text):
    m = re.search(r"```(?:java)?\s*\n(.*?)```", text or "", re.S)
    return m.group(1) if m else (text or "")


def compile_slice(src, d):
    d.mkdir(parents=True, exist_ok=True)
    (d / "Slice.java").write_text(src)
    p = subprocess.run([f"{JAVA_HOME}/bin/javac", "--release", "8", "-nowarn", "-cp", classpath(),
                        "-d", str(d), str(d / "Slice.java")], capture_output=True, text=True)
    return p.returncode == 0, (p.stderr or p.stdout)[:1500]


def execute(d, marker, test):
    try:
        p = subprocess.run([f"{JAVA_HOME}/bin/java", "-cp", classpath([d]), "SliceRunner", "Slice",
                            marker, test], capture_output=True, text=True, timeout=EXEC_TIMEOUT,
                           cwd=d)
    except subprocess.TimeoutExpired:
        return "timeout", ""
    for line in p.stdout.splitlines():
        if line.startswith("RESULT:"):
            return "ok", line[len("RESULT:"):]
        if line.startswith("EXCEPTION:"):
            return "exception", line[len("EXCEPTION:"):]
    return "crash", (p.stderr or "")[-500:]


def verify(client, test, cat, n1, sample, run_dir, pad):
    code, _ = owasp_context(test, with_line_numbers=True)
    c = CWE[cat]
    msgs = prompts.messages(PROMPT, cwe_id=c["id"], cwe_name=c["name"],
                            source_line=n1.get("source_line"), sink_line=n1.get("sink_line"),
                            code=code)
    usage = {"prompt_tokens": 0, "completion_tokens": 0}

    def ask(m, tag):
        rec = client.chat(m, temperature=0.0, max_tokens=4096, sample=sample, tag=tag)
        for k in usage:
            usage[k] += (rec.get("usage") or {}).get(k) or 0
        return rec.get("content", "")

    d = run_dir / cat / test
    reply = ask(msgs, f"n5:{test}")
    src = extract_java(reply)
    ok, err = compile_slice(src, d)
    repaired = False
    if not ok:
        repaired = True
        reply = ask(msgs + [{"role": "assistant", "content": reply},
                            {"role": "user", "content": "The class does not compile:\n" + err +
                             "\nFix it. Keep copying statements verbatim. Reply with ONLY the Java "
                             "source in one ```java code block."}], f"n5r:{test}")
        src = extract_java(reply)
        ok, err = compile_slice(src, d)
    faith, n_checked, missing = faithfulness(src, code)
    res = {"n1_pred": True, "faithfulness": round(faith, 3), "n_checked_stmts": n_checked,
           "unfaithful_lines": missing[:10], "repaired": repaired, **usage}
    if not ok:
        return {**res, "status": "compile_error", "pred": True, "detail": err[:600]}
    status, value = execute(d, MARKERS[cat] + pad, test)
    (d / "result.txt").write_text(f"{status}\n{value}\n")
    res.update(exec_status=status, sink_value=value[:400])
    if status != "ok":
        return {**res, "status": "exec_" + status, "pred": True}
    reached = MARKERS[cat] in value
    if faith < FAITH_MIN:
        return {**res, "status": "unfaithful", "marker_reached": reached, "pred": True}
    return {**res, "status": "verified" if reached else "refuted", "marker_reached": reached,
            "pred": reached}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n1-run", required=True)
    ap.add_argument("--categories", default=",".join(CATEGORIES))
    ap.add_argument("--tests", default="")
    ap.add_argument("--per-category", type=int, default=40)
    ap.add_argument("--sample", type=int, default=0)
    ap.add_argument("--model", default=None)
    ap.add_argument("--workers", type=int, default=None)
    ap.add_argument("--no-pad", action="store_true",
                    help="oracle v1: input is exactly the marker (no attacker padding)")
    a = ap.parse_args()
    pad = "" if a.no_pad else PAD

    build_runner()
    client = LLMClient(model=a.model)
    tests = {t for t in a.tests.split(",") if t}
    sel = cases_by_category(a.categories.split(","), tests, a.per_category)
    run_id = (f"n5-{a.n1_run}" + ("-nopad" if a.no_pad else "") + ("-custom" if tests else "")
              + f"-r{a.sample}")
    run_dir = BUILD / run_id
    print(f"run {run_id} ({client.model}, prompt {PROMPT})")
    for cat, cases in sel.items():
        n1_dir = REPO / "results/raw/owasp" / a.n1_run / cat
        n1 = json.loads((n1_dir / "predictions.json").read_text())
        n1_meta = json.loads((n1_dir / "meta.json").read_text())
        flagged = [t for t in cases if n1.get(t, {}).get("pred")]
        before = dict(client.stats)
        t0 = time.time()
        res = map_concurrent(lambda t: verify(client, t, cat, n1[t], a.sample, run_dir, pad), flagged,
                             max_workers=a.workers, label=cat)
        preds = {t: {"pred": False, "n1_pred": False, "status": "n1_negative"} for t in cases}
        for t, r in zip(flagged, res):
            preds[t] = r if "pred" in r else {"pred": True, "status": "error", "error": r.get("error")}
        delta = {k: client.stats[k] - before[k] for k in client.stats}
        for k in ("prompt_tokens", "completion_tokens", "calls"):
            delta[k] = delta.get(k, 0) + (n1_meta.get("llm") or {}).get(k, 0)
        status = {}
        for p in preds.values():
            status[p["status"]] = status.get(p["status"], 0) + 1
        meta = {"method": "N5", "n1_run": a.n1_run, "prompt": PROMPT, "model": client.model,
                "sample": a.sample, "pad": pad, "n_checked": len(flagged), "status_counts": status,
                "wall_seconds": round(time.time() - t0 + n1_meta["wall_seconds"], 2),
                "llm": delta, "timed_out": False, "dry_run": client.dry_run}
        write_run(run_id, cat, preds, meta)
        print(f"  {cat}: {len(cases)} cases, N1 flagged {len(flagged)}, kept "
              f"{sum(preds[t]['pred'] for t in flagged)}, {status}")
    print(f"done: {run_id}")


if __name__ == "__main__":
    main()
