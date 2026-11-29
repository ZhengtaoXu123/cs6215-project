#!/usr/bin/env python3
"""Mean and spread over repetitions (samples 0, 1, 2) of every LLM-based method.

OWASP (stratified s40 subset, micro metrics) and real projects (CVEs detected, kept
alarms, pooled manual precision). Run ids follow the naming of scripts/run_reps.sh.

  scripts/aggregate_reps.py   -> results/processed/REPETITIONS.md
"""
import csv
import json
import pathlib
import statistics

REPO = pathlib.Path(__file__).resolve().parent.parent
M = "qwen3.6-35b"
SAMPLES = (0, 1, 2)

OWASP = {   # method -> run id for sample k
    "N1 pure LLM": lambda k: f"n1-{M}-s40-r{k}",
    "N5 = N1 + exec-verify": lambda k: f"n5-n1-{M}-s40-r{k}-r{k}",
    "N2 LLM specs -> Tai-e": lambda k: f"n2v1-{M}-ci" + (f"-r{k}" if k else ""),
    "N3 = B0b + triage": lambda k: f"n3-b0b-ci-{M}-s40-r{k}",
    "N3 = B0c + triage": lambda k: f"n3-b0c-ci-{M}-s40-r{k}",
    "N4 = N2 + triage": lambda k: f"n3-n2v1-{M}-ci" + (f"-r{k}" if k else "") + f"-{M}-s40-r{k}",
}
REAL = {
    "B0b (hand-written specs)": lambda k: "b0b-ci",
    "B0c (tuned specs)": lambda k: "b0c-ci",
    "N1 pure LLM, file by file": lambda k: f"n1-{M}-r{k}",
    "N2 LLM specs -> Tai-e": lambda k: f"n2v1-{M}-ci" + (f"-r{k}" if k else ""),
    "N3 = B0b + triage": lambda k: f"n3-b0b-ci-{M}-r{k}",
    "N4 = N2 + triage": lambda k: f"n3-n2v1-{M}-ci" + (f"-r{k}" if k else "") + f"-{M}-r{k}",
}
SUBJECTS = ("spark", "spark27", "jolokia")


def ms(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return "-"
    if len(xs) == 1:
        return f"{xs[0]:.3f} (n=1)"
    return f"{statistics.mean(xs):.3f} ± {statistics.stdev(xs):.3f}"


def owasp_micro(run):
    root = REPO / "results/processed/owasp"
    for name in (run + "@s40", run):
        p = root / name / "metrics.csv"
        if p.exists():
            return {r["category"]: r for r in csv.DictReader(open(p))}["micro"]
    return None


def real_run(subj, run):
    d = REPO / "results/processed/real" / subj / run
    if not (d / "summary.json").exists():
        return None
    s = json.loads((d / "summary.json").read_text())
    labels = json.loads((REPO / "results/labels/real/labels.json").read_text())
    rows = json.loads((d / "alarms.json").read_text())
    labs = [labels.get(f"{subj}|{r['source']}|{r['sink']}") for r in rows]
    tp_hit = any(r.get("cve_hit") and bool(l) and l["label"] == "TP" for r, l in zip(rows, labs))
    return {"detected": s["detected"], "detected_tp": tp_hit, "n": len(rows),
            "tp": sum(bool(l) and l["label"] == "TP" for l in labs),
            "unlabelled": sum(l is None for l in labs)}


def main():
    out = ["# Repetitions (samples 0, 1, 2; temperature 0)", "",
           "The SoCLaaS endpoint is not deterministic at temperature 0, so each sample index is an",
           "independent run of every LLM stage (spec inference, detection, triage, slicing).",
           "Values: mean ± sample standard deviation over the samples that exist.", "",
           "## OWASP Benchmark (160 cases, micro)", "",
           "| method | samples | TPR | FPR | precision | F1 |", "|---|---|---|---|---|---|"]
    for name, rid in OWASP.items():
        ms_ = [owasp_micro(rid(k)) for k in SAMPLES]
        got = [m for m in ms_ if m]
        f = lambda key: ms([float(m[key]) for m in got if m.get(key) not in (None, "")])
        out.append(f"| {name} | {len(got)} | {f('TPR')} | {f('FPR')} | {f('precision')} | {f('F1')} |")

    out += ["", "## Real projects (3 CVEs)", "",
            "Precision is pooled over the 3 subjects with the manual labels (all 348 author-verified;",
            "B0b/B0c and N2 alarms were labelled in round 3, see results/labels/real/REVIEW_round3.md).", "",
            "CVEs detected: an alarm's path contains a fixed method (fix hit). With a TP alarm: at least one",
            "such alarm is labelled TP.", "",
            "| method | samples | CVEs detected per sample | with a TP alarm | kept alarms | precision | unlabelled |",
            "|---|---|---|---|---|---|---|"]
    for name, rid in REAL.items():
        det, dtp, n, prec, unl, got = [], [], [], [], 0, 0
        for k in (SAMPLES if name.startswith("N") else (0,)):   # B0b/B0c: one run, no LLM
            rs = {s: real_run(s, rid(k)) for s in SUBJECTS}
            if any(v is None for s, v in rs.items() if not (s == "jolokia" and name.startswith("N3"))):
                continue
            rs = {s: v for s, v in rs.items() if v}
            got += 1
            det.append(sum(v["detected"] for v in rs.values()))
            dtp.append(sum(v["detected_tp"] for v in rs.values()))
            nn = sum(v["n"] for v in rs.values())
            n.append(nn)
            unl += sum(v["unlabelled"] for v in rs.values())
            labelled = nn - sum(v["unlabelled"] for v in rs.values())
            if labelled:
                prec.append(sum(v["tp"] for v in rs.values()) / labelled)
        out.append(f"| {name} | {got} | {', '.join(f'{d}/3' for d in det) or '-'} | "
                   f"{', '.join(f'{d}/3' for d in dtp) or '-'} | {ms(n)} | "
                   f"{ms(prec) if prec else '-'} | {unl} |")
    text = "\n".join(out) + "\n"
    (REPO / "results/processed/REPETITIONS.md").write_text(text)
    print(text)


if __name__ == "__main__":
    main()
