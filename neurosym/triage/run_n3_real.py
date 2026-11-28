#!/usr/bin/env python3
"""N3 on real projects: LLM triage of Tai-e alarms (Tai-e + LLM-Triage).

Context per alarm (symbolic): the source method, the sink method, and up to
MAX_MID methods on app-level call paths between them (from Tai-e's call graph),
in call-distance order, with project file:line numbers. The CVE fix information
is never used here (it is only used by scripts/score_real.py).

  python3 -m neurosym.triage.run_n3_real spark --base b0b-ci
Output: results/raw/real/<subject>/n3-<base>-<model>-r<sample>/{alarms.json, meta.json}
"""
import argparse
import collections
import json
import re
import sys
import time

from neurosym.cwe import CWE
from neurosym.llm_client import LLMClient, map_concurrent
from neurosym.owasp_io import REPO, model_slug
from neurosym import prompts

sys.path.insert(0, str(REPO / "scripts"))
import real_subjects as rs  # noqa: E402
from score_real import load_app_cg, reach, score  # noqa: E402

PROMPT = "n3_real.v1"
MAX_MID = 6
MAX_METHOD_LINES = 80
KIND = {"spark": "Java web micro-framework (serves static files and routes HTTP requests)",
        "spark27": "Java web micro-framework (serves static files and routes HTTP requests)",
        "jolokia": "JMX-over-HTTP agent (servlet and JDK HTTP server front ends)"}


def parse_sig(sig):
    m = re.match(r"<([\w.$]+): [^ ]+ ([\w<>$]+)\(([^)]*)\)>", sig)
    cls, name, params = m.groups()
    return cls, name, [p for p in params.split(",") if p]


def find_source(subj, cls):
    rel = cls.split("$")[0].replace(".", "/") + ".java"
    for root in rs.source_roots(subj):
        p = root / rel
        if p.exists():
            return p, p.read_text(errors="replace")
    return None, None


def method_text(subj, sig):
    cls, name, params = parse_sig(sig)
    path, src = find_source(subj, cls)
    if not src:
        return None
    if name == "<init>":
        name = cls.split(".")[-1].split("$")[-1]
    pat = re.compile(r"\n([ \t]*(?:@\w+(?:\([^)]*\))?\s*)*(?:(?:public|private|protected|static|final|"
                     r"synchronized|abstract)\s+)*(?:<[^>]+>\s+)?(?:[\w<>\[\],.? ]+\s+)?"
                     + re.escape(name) + r"\s*\(([^)]*)\)[^{;]*)\{")
    cands = []
    for m in pat.finditer(src):
        n_par = len([p for p in m.group(2).split(",") if p.strip()])
        depth, j = 0, m.end() - 1
        while j < len(src):
            if src[j] == "{":
                depth += 1
            elif src[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        start = m.start(1)
        cands.append((n_par == len(params), start, src[start:j + 1]))
    if not cands:
        return None
    cands.sort(key=lambda c: not c[0])
    _, start, body = cands[0]
    first = src.count("\n", 0, start) + 1
    lines = body.splitlines()
    if len(lines) > MAX_METHOD_LINES:
        lines = lines[:MAX_METHOD_LINES] + ["    ... (truncated)"]
    rel = path.relative_to(rs.REAL / subj["slug"])
    shown = "\n".join(f"{first + i:5d}| {l}" for i, l in enumerate(lines))
    return f"=== {rel} :: {cls.split('.')[-1]}.{parse_sig(sig)[1]} ===\n{shown}"


def path_methods(src_m, snk_m, callees, callers):
    around = reach({src_m}, callees) | reach({src_m}, callers)
    mids = (around & reach({snk_m}, callers)) - {src_m, snk_m}
    # order by call distance from the source (undirected BFS)
    dist, q = {src_m: 0}, collections.deque([src_m])
    while q:
        n = q.popleft()
        for m in set(callees.get(n, ())) | set(callers.get(n, ())):
            if m not in dist:
                dist[m] = dist[n] + 1
                q.append(m)
    return sorted(mids, key=lambda m: (dist.get(m, 99), m))[:MAX_MID]


def describe(point_sig_line, stmt):
    sig, line = point_sig_line.rsplit("@L", 1)
    cls, name, _ = parse_sig(sig)
    return f"{cls}.{name} (line {line}): `{stmt}`"


def triage(client, subj_name, subj, alarm, callees, callers, sample, prompt=PROMPT):
    src_sig = alarm["source"].rsplit("@L", 1)[0]
    snk_sig = alarm["sink"].rsplit("@L", 1)[0]
    blocks, seen = [], set()
    for sig in [src_sig, snk_sig, *path_methods(src_sig, snk_sig, callees, callers)]:
        if sig in seen:
            continue
        seen.add(sig)
        t = method_text(subj, sig)
        if t:
            blocks.append(t)
    c = CWE[subj["category"]]
    msgs = prompts.messages(prompt, cwe_id=c["id"], cwe_name=c["name"], cwe_desc=c["desc"],
                            project=subj["slug"].split("_CVE")[0].replace("__", "/"),
                            project_kind=KIND.get(subj_name, "Java project"),
                            source=describe(alarm["source"], alarm["source_stmt"]),
                            sink=describe(alarm["sink"], alarm["sink_stmt"]),
                            code="\n\n".join(blocks))
    obj, rec = client.chat_json(msgs, temperature=0.0, max_tokens=4096, sample=sample,
                                tag=f"n3r:{subj_name}:{alarm['source']}->{alarm['sink']}")
    usage = rec.get("usage") or {}
    base = {"n_methods_shown": len(blocks), "prompt_tokens": usage.get("prompt_tokens"),
            "completion_tokens": usage.get("completion_tokens")}
    if not isinstance(obj, dict) or not isinstance(obj.get("true_positive"), bool):
        return {**base, "keep": True, "parse_error": True}
    keep = obj["true_positive"] and obj.get("chain_complete", True) is not False
    return {**base, "keep": keep, "reason": obj.get("reason"), "chain_complete": obj.get("chain_complete"),
            "value_chain": obj.get("value_chain"),
            "confidence": obj.get("confidence"), "analysis": obj.get("analysis")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("subject", choices=sorted(rs.SUBJECTS))
    ap.add_argument("--base", required=True)
    ap.add_argument("--sample", type=int, default=0)
    ap.add_argument("--model", default=None)
    ap.add_argument("--workers", type=int, default=None)
    ap.add_argument("--prompt", default=PROMPT, help="n3_real.v1 (default) or n3_real.v2 (same-value check)")
    a = ap.parse_args()
    subj = rs.SUBJECTS[a.subject]
    client = LLMClient(model=a.model)
    rows, _ = score(a.subject, a.base)   # alarms of the base run (fix info is not passed on)
    base_dir = REPO / "results/raw/real" / a.subject / a.base
    callees, callers = load_app_cg(base_dir / "call-edges.txt.gz", tuple(subj["app_prefixes"]))
    alarms = [{k: r[k] for k in ("source", "sink", "source_stmt", "sink_stmt")} for r in rows]
    t0 = time.time()
    res = map_concurrent(lambda al: triage(client, a.subject, subj, al, callees, callers, a.sample, a.prompt),
                         alarms, max_workers=a.workers, label=a.subject)
    out_rows = []
    for al, r in zip(alarms, res):
        out_rows.append({**al, **(r if "keep" in r else {"keep": True, "error": r.get("error")})})
    pv = "" if a.prompt == PROMPT else "-" + a.prompt.rsplit(".", 1)[-1]
    run = f"n3{pv}-{a.base}-{model_slug(client.model)}-r{a.sample}"
    out = REPO / "results/raw/real" / a.subject / run
    out.mkdir(parents=True, exist_ok=True)
    (out / "alarms.json").write_text(json.dumps(out_rows, indent=1))
    base_meta = json.loads((base_dir / "meta.json").read_text())
    meta = {"method": "N3-real", "base_run": a.base, "prompt": a.prompt, "model": client.model,
            "sample": a.sample, "n_triaged": len(alarms),
            "wall_seconds": round(time.time() - t0 + base_meta["wall_seconds"], 2),
            "llm": dict(client.stats), "dry_run": client.dry_run}
    (out / "meta.json").write_text(json.dumps(meta, indent=1))
    print(f"{run}: {len(alarms)} alarms, kept {sum(r['keep'] for r in out_rows)}")


if __name__ == "__main__":
    main()
