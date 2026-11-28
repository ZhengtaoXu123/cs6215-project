#!/usr/bin/env python3
"""Table of all scored real-project runs (results/processed/real/<subject>/<run>/summary.json).

  scripts/compare_real.py   -> results/processed/real/COMPARISON.md
"""
import json
import pathlib

REPO = pathlib.Path(__file__).resolve().parent.parent
ROOT = REPO / "results/processed/real"


def label(run):
    if run.startswith("n1-"):
        return "N1 pure LLM, file by file"
    if run.startswith("n3-n2"):
        return "N4 = N2 + LLM triage"
    if run.startswith("n3-"):
        return f"N3 = {run.split('-')[1].upper()} + LLM triage"
    if run.startswith("n2"):
        return "N2 (official + LLM specs) -> Tai-e"
    return {"b0a": "B0a official specs", "b0b": "B0b + a-priori specs",
            "b0c": "B0c + tuned specs"}.get(run.split("-")[0], run)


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
        if not run.startswith(("n1-", "n3-")):
            continue
        a = agg.setdefault(label(run), [0, 0, 0])
        for r in json.loads(d.read_text()):
            lab = labels.get(f"{subj}|{r['source']}|{r['sink']}")
            if lab is None:
                continue
            a[0] += 1
            a[1] += lab["label"] == "TP"
            a[2] += lab["category"] == "cve-variant"
    rows = ["Pooled manual precision over the 3 CVEs (sensitivity: jar-handler variant as TP / as FP)", "",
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
