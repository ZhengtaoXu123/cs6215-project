#!/usr/bin/env python3
"""Score Tai-e runs on CWE-Bench-Java subjects.

Alarm   = distinct (source call site, sink call site) pair whose source and sink both
          lie in application code (JDK/library-internal endpoints are not actionable).
CVE hit = an alarm whose taint path passes through a method changed by the CVE fix
          (fix_info.csv, main code only). Tai-e reports only flow endpoints (its TFG is
          pruned), so the path is approximated on the app-level call graph: methods that
          call or are called by the source method AND can reach the sink method.
Detected = at least one CVE hit (the CWE-Bench-Java / IRIS criterion).

  scripts/score_real.py spark b0b-ci
"""
import argparse
import collections
import csv
import gzip
import json
import re
import sys

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))
from real_subjects import REPO, SUBJECTS  # noqa: E402

FIX_INFO = REPO / "subjects/cwe-bench-java/data/fix_info.csv"
_NODE = re.compile(r'"(?:VarNode)\{(<[^>]+>)/[^"]*\}"')
_EDGE = re.compile(r'^\s*"(.+?)"\s*->\s*"(.+?)"')


def fixed_methods(slug):
    out = set()
    for r in csv.DictReader(open(FIX_INFO)):
        if r["project_slug"] != slug or "src/main/java/" not in r["file"] or not r["method"]:
            continue
        pkg_path = r["file"].split("src/main/java/")[1][:-len(".java")]
        outer = pkg_path.replace("/", ".")
        out.add((outer, r["method"]))
    return out


def node_method(node):
    m = re.match(r"VarNode\{(<[^>]+>)/", node)
    return m.group(1) if m else None


def load_app_cg(path, prefixes):
    """Method-level call graph restricted to application methods (Tai-e call-edges dump)."""
    callees, callers = collections.defaultdict(set), collections.defaultdict(set)
    if not path.exists():
        return callees, callers
    with gzip.open(path, "rt") as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) != 2:
                continue
            caller = parts[0].split(">/")[0] + ">"
            callee = parts[1]
            if caller[1:].startswith(prefixes) and callee[1:].startswith(prefixes):
                callees[caller].add(callee)
                callers[callee].add(caller)
    return callees, callers


def load_tfg(path):
    fwd, bwd = collections.defaultdict(set), collections.defaultdict(set)
    nodes = set()
    with gzip.open(path, "rt") as f:
        for line in f:
            m = _EDGE.match(line)
            if m:
                a, b = m.groups()
                fwd[a].add(b)
                bwd[b].add(a)
                nodes.update((a, b))
    return nodes, fwd, bwd


def reach(starts, g):
    seen, todo = set(starts), list(starts)
    while todo:
        n = todo.pop()
        for m in g.get(n, ()):
            if m not in seen:
                seen.add(m)
                todo.append(m)
    return seen


def sig_class_method(sig):
    m = re.match(r"<([\w.$]+): [^ ]+ ([\w<>$]+)\(", sig)
    cls, name = m.groups()
    return cls.split("$")[0], name


def score(subject, run):
    s = SUBJECTS[subject]
    d = REPO / "results/raw/real" / subject / run
    if (d / "findings.json").exists():   # pure-LLM per-file run: finding = alarm
        meta = json.loads((d / "meta.json").read_text())
        fixed = fixed_methods(s["slug"])
        rows = []
        for fr in json.loads((d / "findings.json").read_text()):
            for f in fr["findings"]:
                if not isinstance(f, dict):
                    continue
                m = str(f.get("method", "")).split("(")[0].strip()
                hit = (fr["class"], m) in fixed
                rows.append({"source": f.get("source"), "sink": f"{fr['class']}.{m}@L{f.get('sink_line')}",
                             "cve_hit": hit, "fixed_methods_on_path": [f"{fr['class']}.{m}"] if hit else [],
                             "confidence": f.get("confidence"), "explanation": f.get("explanation")})
        return rows, {"subject": subject, "run": run, "n_files": meta["n_files"],
                      "n_files_flagged": sum(1 for fr in json.loads((d / "findings.json").read_text())
                                             if fr["findings"]),
                      "n_alarms": len(rows), "n_cve_alarms": sum(r["cve_hit"] for r in rows),
                      "detected": any(r["cve_hit"] for r in rows), "n_fixed_methods": len(fixed),
                      "wall_seconds": meta.get("wall_seconds"), "llm": meta.get("llm")}
    if (d / "alarms.json").exists():   # LLM triage run: the kept subset of its base run's alarms
        meta = json.loads((d / "meta.json").read_text())
        base_rows, base_sum = score(subject, meta["base_run"])
        kept = {(r["source"], r["sink"]) for r in json.loads((d / "alarms.json").read_text())
                if r.get("keep")}
        rows = [r for r in base_rows if (r["source"], r["sink"]) in kept]
        return rows, {"subject": subject, "run": run, "base_run": meta["base_run"],
                      "n_base_alarms": len(base_rows), "n_alarms": len(rows),
                      "n_cve_alarms": sum(r["cve_hit"] for r in rows),
                      "detected": any(r["cve_hit"] for r in rows),
                      "n_fixed_methods": base_sum["n_fixed_methods"],
                      "wall_seconds": meta.get("wall_seconds"), "llm": meta.get("llm")}
    flows = json.loads((d / "flows.json").read_text())
    pre = tuple(s["app_prefixes"])
    alarms = {}
    for f in flows:
        if f["source"]["class"].startswith(pre) and f["sink"]["class"].startswith(pre):
            key = (f["source"]["method"], f["source"]["line"], f["sink"]["method"], f["sink"]["line"])
            alarms.setdefault(key, f)
    fixed = fixed_methods(s["slug"])
    callees, callers = load_app_cg(d / "call-edges.txt.gz", pre)
    rows = []
    for (src_m, src_l, snk_m, snk_l), f in alarms.items():
        # methods between source and sink: related to the source method (calls it or is
        # called by it) AND able to reach the sink method, in the app-level call graph
        around_src = reach({src_m}, callees) | reach({src_m}, callers)
        to_sink = reach({snk_m}, callers)
        path_methods = (around_src & to_sink) | {src_m, snk_m}
        hits = sorted({f"{c}.{m}" for c, m in map(sig_class_method, path_methods) if (c, m) in fixed})
        rows.append({"source": f"{src_m}@L{src_l}", "sink": f"{snk_m}@L{snk_l}",
                     "source_stmt": f["source"].get("stmt"), "sink_stmt": f["sink"].get("stmt"),
                     "cve_hit": bool(hits), "fixed_methods_on_path": hits})
    meta = json.loads((d / "meta.json").read_text())
    summary = {"subject": subject, "run": run, "n_raw_flows": len(flows), "n_alarms": len(rows),
               "n_cve_alarms": sum(r["cve_hit"] for r in rows),
               "detected": any(r["cve_hit"] for r in rows), "n_fixed_methods": len(fixed),
               "wall_seconds": meta.get("wall_seconds"),
               "llm": meta.get("llm")}
    return rows, summary


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("subject", choices=sorted(SUBJECTS))
    ap.add_argument("run")
    a = ap.parse_args()
    rows, summary = score(a.subject, a.run)
    out = REPO / "results/processed/real" / a.subject / a.run
    out.mkdir(parents=True, exist_ok=True)
    (out / "alarms.json").write_text(json.dumps(rows, indent=1))
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
