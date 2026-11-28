#!/usr/bin/env python3
"""Table of all scored real-project runs (results/processed/real/<subject>/<run>/summary.json).

  scripts/compare_real.py   -> results/processed/real/COMPARISON.md
"""
import json
import pathlib

REPO = pathlib.Path(__file__).resolve().parent.parent
ROOT = REPO / "results/processed/real"


def label(run):
    """Method name of a run id (repetitions keep the method name; the run column shows -r<k>)."""
    r = run
    n5 = r.startswith("n5-")
    if n5:
        r = r[3:]
    if r.startswith("n1-"):
        name = "N1 pure LLM, file by file"
    elif r.startswith("n3-v2-n2v1"):
        name = "N4v2 = N2 + triage v2 (same-value check)"
    elif r.startswith("n3-n2v1"):
        name = "N4 = N2 + LLM triage" + (" (1-obj)" if "-1-obj-" in r else "")
    elif r.startswith("n3-"):
        name = f"N3 = {r.split('-')[1].upper()} + LLM triage"
    elif r.startswith("n2"):
        cs = "2-obj" if "2-obj" in r else "1-obj" if "1-obj" in r else "ci"
        name = f"N2 (official + LLM specs) -> Tai-e {cs}"
    else:
        name = {"b0a": "B0a official specs", "b0b": "B0b + a-priori specs",
                "b0c": "B0c + tuned specs"}.get(r.split("-")[0], r)
    return name + (" + N5 exec-verify" if n5 else "")


LABELS = REPO / "results/labels/real/labels.json"


def precision(subj, run_dir):
    """TP / labelled among the run's alarms (only LLM-filtered runs are labelled)."""
    if not LABELS.exists() or not (run_dir / "alarms.json").exists():
        return "-"
    labels = json.loads(LABELS.read_text())
    rows = json.loads((run_dir / "alarms.json").read_text())
    labs = [labels.get(f"{subj}|{r['source']}|{r['sink']}") for r in rows]
    if not rows or any(l is None for l in labs):
        return "-" if rows else "n/a"
    tp = sum(l["label"] == "TP" for l in labs)
    return f"{tp}/{len(rows)} = {tp / len(rows):.2f}"


def sensitivity():
    """Pooled manual precision per LLM method, with 'cve-variant' labels (spark 2.5.1 jar
    handler: same weakness, not covered by the official fix) counted as TP and as FP."""
    if not LABELS.exists():
        return []
    labels = json.loads(LABELS.read_text())
    agg = {}
    for d in sorted(ROOT.glob("*/*/alarms.json")):
        subj, run = d.parts[-3], d.parts[-2]
        if not run.startswith(("n1-", "n3-", "n5-")) or not run.endswith("-r0"):
            continue
        a = agg.setdefault(label(run), [0, 0, 0])
        for r in json.loads(d.read_text()):
            lab = labels.get(f"{subj}|{r['source']}|{r['sink']}")
            if lab is None:
                continue
            a[0] += 1
            a[1] += lab["label"] == "TP"
            a[2] += lab["category"] == "cve-variant"
    rows = ["Pooled manual precision over the 3 CVEs, sample 0 (sensitivity: jar-handler variant as TP / as FP)", "",
            "| method | labelled | precision (variant = TP) | precision (variant = FP) |",
            "|---|---|---|---|"]
    for m, (n, tp, var) in sorted(agg.items()):
        rows.append(f"| {m} | {n} | {tp}/{n} = {tp / n:.2f} | {tp - var}/{n} = {(tp - var) / n:.2f} |")
    return rows


def main():
    out = ["| subject | method | run | alarms | CVE-path alarms | CVE detected | precision (manual) | LLM calls | tokens in+out | time (s) |",
           "|---|---|---|---|---|---|---|---|---|---|"]
    for subj in sorted(p.name for p in ROOT.iterdir() if p.is_dir()):
        runs = sorted((p for p in (ROOT / subj).iterdir() if (p / "summary.json").exists()),
                      key=lambda p: (p.name.startswith("n3"), p.name.startswith("n2"), p.name))
        for p in runs:
            s = json.loads((p / "summary.json").read_text())
            llm = s.get("llm") or {}
            calls = llm.get("calls", 0) + llm.get("cache_hits", 0)
            tok = f"{llm.get('prompt_tokens', 0)}+{llm.get('completion_tokens', 0)}" if llm else "-"
            base = f" (of {s['n_base_alarms']})" if "n_base_alarms" in s else ""
            out.append(f"| {subj} | {label(s['run'])} | {s['run']} | {s['n_alarms']}{base} | "
                       f"{s['n_cve_alarms']} | {'yes' if s['detected'] else 'no'} | {precision(subj, p)} | {calls or '-'} | "
                       f"{tok} | {s.get('wall_seconds') or 0:.0f} |")
    out += ["", *sensitivity()]
    text = "\n".join(out)
    (ROOT / "COMPARISON.md").write_text(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
