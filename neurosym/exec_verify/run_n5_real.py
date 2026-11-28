#!/usr/bin/env python3
"""N5 on real projects: execution-checked slice witness for alarms kept by another method.

Same idea as the OWASP N5 (neurosym/exec_verify/run_n5.py), adapted to real code:
 - the slice may call the project's public helpers (the project's classes and runtime
   dependencies are on the classpath), so normalization such as Spark's
   UriPath.canonical() really runs;
 - object fields get the deployment-harness configuration (e.g. Spark's /public, /var/www);
 - context = the methods on the claimed flow: for a Tai-e alarm (N4 = N2 + triage) the
   source method, the sink method and call-path methods (as in N3-real); for a pure-LLM
   finding (N1-real) the flagged method and its app-level callers (call graph of the
   b0a-ci run), since N1 often names a caller-supplied parameter as the source;
 - oracle: the attacker picks the payload, so every CWE marker variant is tried, and the
   alarm is VERIFIED if one full marker reaches the sink value. Path traversal tries both
   `/../` and the backslash form `\\..\\` of the published CVE-2016-9177 proof of concept
   (UriPath.canonical() does not treat a backslash as a separator).
Unfaithful / non-compiling / throwing slices keep the alarm (N5 can only remove alarms).

  python3 -m neurosym.exec_verify.run_n5_real spark --base n3-n2v1-qwen3.6-35b-ci-qwen3.6-35b-r0
  python3 -m neurosym.exec_verify.run_n5_real spark --base n1-qwen3.6-35b-r0
Output: results/raw/real/<subject>/n5-<base>-r<sample>/ (alarms.json for a triage base,
findings.json for an N1 base), scored by scripts/score_real.py like its base.
"""
import argparse
import collections
import json
import re
import subprocess
import sys
import time

from neurosym.cwe import CWE
from neurosym.exec_verify.run_n5 import EXEC_TIMEOUT, FAITH_MIN, JAVA_HOME, PAD, extract_java, faithfulness
from neurosym.llm_client import LLMClient, map_concurrent
from neurosym.owasp_io import REPO
from neurosym.triage.run_n3_real import KIND, describe, find_source, method_text, parse_sig, path_methods
from neurosym import prompts

sys.path.insert(0, str(REPO / "scripts"))
import real_subjects as rs  # noqa: E402
from score_real import load_app_cg  # noqa: E402

PROMPT = "n5_real.v1"
BUILD = REPO / "build/n5real"
RUNNER_SRC = REPO / "neurosym/exec_verify/java/real/SliceRunner.java"   # URI accessors percent-encode
RESOURCES = REPO / "neurosym/exec_verify/java/resources"
JAVAEE = REPO / "subjects/BenchmarkJava/target/deps-provided/javaee-api-8.0.1.jar"
MAX_CALLERS = 6
MARKERS = {"pathtraver": ["TNT9q/../x", "TNT9q\\..\\x"], "xss": ["TNT9q<b>"],
           "cmdi": ["TNT9q;id"], "sqli": ["TNT9q' OR 1=1"]}
CONFIG = {
    "spark": 'staticFiles.location("/public") and staticFiles.externalLocation("/var/www"): '
             'ClassPathResourceHandler and JarResourceHandler with baseResource "/public", '
             'ExternalResourceHandler with baseResource "/var/www", welcomeFile "index.html"; '
             'the request is not an include (include attributes are null).',
    "jolokia": "default agent configuration (no callback/mimeType restrictions configured); the "
               "JDK HTTP server front end reads the same values from the request URI and query "
               "string as the servlet does (request.getRequestURI(), request.getQueryString()).",
}
CONFIG["spark27"] = CONFIG["spark"]
# a slice may declare the configuration as constant fields
_CONST = re.compile(r'^(?:(?:private|public|protected)\s+)?static\s+(?:final\s+)?[\w.<>\[\]]+\s+\w+\s*='
                    r'\s*("[^"]*"|null|true|false|-?\d+L?)\s*;$')


def classpath(subj, extra=()):
    parts = [str(JAVAEE), str(BUILD / "runner"), *map(str, rs.class_dirs(subj))]
    for m in subj["modules"]:
        for j in sorted((rs.build_dir(subj, m) / "deps").glob("*.jar")):
            if "servlet-api" not in j.name:          # javaee-api provides the servlet API
                parts.append(str(j))
    return ":".join(parts + [str(e) for e in extra])


def build_runner():
    out = BUILD / "runner"
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run([f"{JAVA_HOME}/bin/javac", "--release", "8", "-nowarn", "-cp", str(JAVAEE),
                    "-d", str(out), str(RUNNER_SRC)], check=True, capture_output=True)
    import shutil
    shutil.copytree(RESOURCES, out, dirs_exist_ok=True)


def compile_slice(subj, src, d):
    d.mkdir(parents=True, exist_ok=True)
    (d / "Slice.java").write_text(src)
    p = subprocess.run([f"{JAVA_HOME}/bin/javac", "--release", "8", "-nowarn", "-cp", classpath(subj),
                        "-d", str(d), str(d / "Slice.java")], capture_output=True, text=True)
    return p.returncode == 0, (p.stderr or p.stdout)[:1500]


_LIT = re.compile(r'"([A-Za-z][\w.-]{1,30})"')
_CONSTREF = re.compile(r"\b[A-Z]\w*Key\.([A-Z][A-Z0-9_]+)\b")   # ConfigKey.MIME_TYPE -> mimeType


def param_names(text):
    names = set(_LIT.findall(text))
    for c in _CONSTREF.findall(text):
        w = c.lower().split("_")
        names.add(w[0] + "".join(x.title() for x in w[1:]))
    return ",".join(sorted(names)) or "TEST"


def execute(subj, d, marker, names):
    try:
        p = subprocess.run([f"{JAVA_HOME}/bin/java", "-cp", classpath(subj, [d]), "SliceRunner", "Slice",
                            marker, names], capture_output=True, text=True, timeout=EXEC_TIMEOUT, cwd=d)
    except subprocess.TimeoutExpired:
        return "timeout", ""
    for line in p.stdout.splitlines():
        if line.startswith("RESULT:"):
            return "ok", line[len("RESULT:"):]
        if line.startswith("EXCEPTION:"):
            return "exception", line[len("EXCEPTION:"):]
    return "crash", (p.stderr or "")[-500:]


_REQ = re.compile(r"\bHttpServletRequest\s+(\w+)")


def faithful(src, code):
    """faithfulness() after (1) dropping configuration constants and (2) renaming every
    HttpServletRequest variable (pReq, httpRequest, ...) to `request` on both sides."""
    kept = "\n".join(l for l in src.splitlines() if not _CONST.match(l.strip()))
    for name in set(_REQ.findall(code + "\n" + kept)) - {"request"}:
        kept = re.sub(rf"\b{name}\b", "request", kept)
        code = re.sub(rf"\b{name}\b", "request", code)
    return faithfulness(kept, code)


# ---------------------------------------------------------------------------
# items: what to verify, with the claimed flow and its code context

def taie_items(subj_name, subj, base):
    d = REPO / "results/raw/real" / subj_name / base
    meta = json.loads((d / "meta.json").read_text())
    cg = REPO / "results/raw/real" / subj_name / meta["base_run"] / "call-edges.txt.gz"
    callees, callers = load_app_cg(cg, tuple(subj["app_prefixes"]))
    rows = json.loads((d / "alarms.json").read_text())
    items = []
    for i, r in enumerate(rows):
        if not r["keep"]:
            continue
        src_sig, snk_sig = (r[k].rsplit("@L", 1)[0] for k in ("source", "sink"))
        sigs = [src_sig, snk_sig, *path_methods(src_sig, snk_sig, callees, callers)]
        items.append({"idx": i, "source": describe(r["source"], r["source_stmt"]),
                      "sink": describe(r["sink"], r["sink_stmt"]), "sigs": list(dict.fromkeys(sigs))})
    return rows, items


def n1_items(subj_name, subj, base):
    d = REPO / "results/raw/real" / subj_name / base
    files = json.loads((d / "findings.json").read_text())
    callees, callers = load_app_cg(REPO / "results/raw/real" / subj_name / "b0a-ci/call-edges.txt.gz",
                                   tuple(subj["app_prefixes"]))
    nodes = set(callees) | set(callers) | {m for v in callees.values() for m in v}
    items = []
    for fi, fr in enumerate(files):
        for ji, f in enumerate(fr["findings"]):
            if not isinstance(f, dict):
                continue
            name = str(f.get("method", "")).split("(")[0].strip()
            mname = "<init>" if name == fr["class"].split(".")[-1] else name
            own = sorted(n for n in nodes if parse_sig(n)[0] == fr["class"] and parse_sig(n)[1] == mname)
            ups, dist, q = [], {m: 0 for m in own}, collections.deque(own)
            while q and len(ups) < MAX_CALLERS:
                n = q.popleft()
                for c in sorted(callers.get(n, ())):
                    if c not in dist:
                        dist[c] = dist[n] + 1
                        ups.append(c)
                        q.append(c)
            line = f.get("sink_line")
            path = next((p for p in (r / (fr["class"].split("$")[0].replace(".", "/") + ".java")
                                     for r in rs.source_roots(subj)) if p.exists()), None)
            stmt = ""
            if path and isinstance(line, int):
                ls = path.read_text(errors="replace").splitlines()
                stmt = ls[line - 1].strip() if 0 < line <= len(ls) else ""
            items.append({"idx": (fi, ji), "source": str(f.get("source")),
                          "sink": f"{fr['class']}.{name} (line {line}): `{stmt}`",
                          "sigs": own[:2] + ups[:MAX_CALLERS], "fallback_cls": fr["class"]})
    return files, items


def verify(client, subj_name, subj, item, sample, run_dir):
    blocks = [t for t in (method_text(subj, s) for s in item["sigs"]) if t]
    code = "\n\n".join(blocks)
    heads = []
    for cls in dict.fromkeys(parse_sig(s)[0] for s in item["sigs"]):
        path, text = find_source(subj, cls)
        if text:
            imp = [l.strip() for l in text.splitlines() if l.startswith(("package ", "import "))]
            heads.append(f"// {path.name}\n" + "\n".join(imp))
    shown = ("Package and imports of the files involved:\n" + "\n\n".join(heads) + "\n\n" + code) if heads else code
    c = CWE[subj["category"]]
    msgs = prompts.messages(PROMPT, cwe_id=c["id"], cwe_name=c["name"],
                            project=subj["slug"].split("_CVE")[0].replace("__", "/"),
                            project_kind=KIND.get(subj_name, "Java project"), config=CONFIG[subj_name],
                            source=item["source"], sink=item["sink"], code=shown)
    usage = {"prompt_tokens": 0, "completion_tokens": 0}

    def ask(m, tag):
        rec = client.chat(m, temperature=0.0, max_tokens=4096, sample=sample, tag=tag)
        for k in usage:
            usage[k] += (rec.get("usage") or {}).get(k) or 0
        return rec.get("content", "")

    key = re.sub(r"[^\w]+", "_", str(item["idx"]))
    d = run_dir / key
    tag = f"n5real:{subj_name}:{item['source'][:80]}->{item['sink'][:120]}"
    reply = ask(msgs, tag)
    src = extract_java(reply)
    ok, err = compile_slice(subj, src, d)
    repaired = False
    if not ok:
        repaired = True
        reply = ask(msgs + [{"role": "assistant", "content": reply},
                            {"role": "user", "content": "The class does not compile:\n" + err +
                             "\nFix it. Keep copying statements verbatim. Reply with ONLY the Java "
                             "source in one ```java code block."}], tag + ":repair")
        src = extract_java(reply)
        ok, err = compile_slice(subj, src, d)
    faith, n_checked, missing = faithful(src, code)
    res = {"faithfulness": round(faith, 3), "n_checked_stmts": n_checked, "n_methods_shown": len(blocks),
           "unfaithful_lines": missing[:10], "repaired": repaired, **usage}
    if not ok:
        return {**res, "status": "compile_error", "keep": True, "detail": err[:600]}
    runs, reached = [], False
    names = param_names(code + "\n" + src)
    for mk in MARKERS[subj["category"]]:
        status, value = execute(subj, d, mk + PAD, names)
        runs.append({"marker": mk, "exec_status": status, "sink_value": value[:300]})
        reached |= status == "ok" and mk in value
    (d / "result.json").write_text(json.dumps(runs, indent=1))
    res["runs"] = runs
    if not any(r["exec_status"] == "ok" for r in runs):
        return {**res, "status": "exec_" + runs[0]["exec_status"], "keep": True}
    if faith < FAITH_MIN:
        return {**res, "status": "unfaithful", "marker_reached": reached, "keep": True}
    return {**res, "status": "verified" if reached else "refuted", "marker_reached": reached,
            "keep": reached}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("subject", choices=sorted(rs.SUBJECTS))
    ap.add_argument("--base", required=True, help="an N1-real run or an N3-real triage run")
    ap.add_argument("--sample", type=int, default=0)
    ap.add_argument("--model", default=None)
    ap.add_argument("--workers", type=int, default=None)
    a = ap.parse_args()
    subj = rs.SUBJECTS[a.subject]
    build_runner()
    client = LLMClient(model=a.model)
    base_dir = REPO / "results/raw/real" / a.subject / a.base
    base_meta = json.loads((base_dir / "meta.json").read_text())
    is_n1 = (base_dir / "findings.json").exists()
    data, items = (n1_items if is_n1 else taie_items)(a.subject, subj, a.base)
    run = f"n5-{a.base}-r{a.sample}"
    run_dir = BUILD / a.subject / run
    t0 = time.time()
    res = map_concurrent(lambda it: verify(client, a.subject, subj, it, a.sample, run_dir), items,
                         max_workers=a.workers, label=a.subject)
    res = [r if "keep" in r else {"keep": True, "status": "error", "error": r.get("error")} for r in res]
    out = REPO / "results/raw/real" / a.subject / run
    out.mkdir(parents=True, exist_ok=True)
    if is_n1:
        files = [dict(fr, findings=list(fr["findings"])) for fr in data]
        drop = {it["idx"] for it, r in zip(items, res) if not r["keep"]}
        for fi, fr in enumerate(files):
            fr["findings"] = [f for ji, f in enumerate(fr["findings"]) if (fi, ji) not in drop]
        (out / "findings.json").write_text(json.dumps(files, indent=1))
    else:
        rows = [dict(r) for r in data]
        for it, r in zip(items, res):
            rows[it["idx"]]["keep"] = r["keep"]
            rows[it["idx"]]["n5"] = r["status"]
        (out / "alarms.json").write_text(json.dumps(rows, indent=1))
    detail = [{"source": it["source"], "sink": it["sink"], **r} for it, r in zip(items, res)]
    (out / "n5_results.json").write_text(json.dumps(detail, indent=1))
    status = collections.Counter(r["status"] for r in res)
    llm = dict(client.stats)
    for k in ("prompt_tokens", "completion_tokens", "calls"):
        llm[k] = llm.get(k, 0) + (base_meta.get("llm") or {}).get(k, 0)
    meta = {**{k: base_meta[k] for k in ("base_run", "n_files") if k in base_meta},
            "method": "N5-real", "n5_base": a.base, "prompt": PROMPT, "model": client.model,
            "sample": a.sample, "n_checked": len(items), "status_counts": dict(status),
            "wall_seconds": round(time.time() - t0 + base_meta["wall_seconds"], 2),
            "llm": llm, "dry_run": client.dry_run}
    (out / "meta.json").write_text(json.dumps(meta, indent=1))
    print(f"{run}: checked {len(items)}, kept {sum(r['keep'] for r in res)}, {dict(status)}")


if __name__ == "__main__":
    main()
