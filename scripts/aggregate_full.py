#!/usr/bin/env python3
"""Full OWASP Benchmark (1,478 cases): mean ± sd over samples 0-2 for every method, on all
cases and on the 1,318 held-out cases (those outside the s40 development subset).

  scripts/aggregate_full.py   -> results/processed/FULL.md
"""
import csv
import pathlib
import statistics
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from neurosym.owasp_io import cases_by_category  # noqa: E402

M = "qwen3.6-35b"
SAMPLES = (0, 1, 2)
n2 = lambda k: f"n2v1-{M}-ci" + (f"-r{k}" if k else "")
METHODS = {   # method -> run id for sample k (Tai-e baselines: one run, no LLM)
    "B0a": lambda k: "b0a-ci",
    "B0b": lambda k: "b0b-ci",
    "B0c": lambda k: "b0c-ci",
    "B0c 1-obj": lambda k: "b0c-1-obj",
    "N1": lambda k: f"n1-{M}-full-r{k}",
    "N2": n2,
    "N3 (B0b)": lambda k: f"n3-b0b-ci-{M}-full-r{k}",
    "N3 (B0c)": lambda k: f"n3-b0c-ci-{M}-full-r{k}",
    "N4": lambda k: f"n3-{n2(k)}-{M}-full-r{k}",
    "N5": lambda k: f"n5-n1-{M}-full-r{k}-r{k}",
}
S40 = {t for ts in cases_by_category(per_category=40).values() for t in ts}


def metrics(run, keep):
    rows = [r for r in csv.DictReader(open(REPO / "results/processed/owasp" / run / "predictions.csv"))
            if keep(r["test"])]
    lab = lambda r: r["label"] == "True"
    pred = lambda r: r["pred"] == "True"
    tp = sum(lab(r) and pred(r) for r in rows)
    fp = sum(not lab(r) and pred(r) for r in rows)
    pos = sum(lab(r) for r in rows)
    neg = len(rows) - pos
    prec = tp / (tp + fp) if tp + fp else 0.0
    tpr = tp / pos
    return {"TPR": tpr, "FPR": fp / neg, "precision": prec,
            "F1": 2 * prec * tpr / (prec + tpr) if prec + tpr else 0.0, "FP": fp, "TP": tp}


def ms(xs):
    if len(set(xs)) == 1 and len(xs) > 1 and xs[0] == xs[-1]:
        return f"{xs[0]:.3f}" + (" ± 0.000" if len(xs) > 1 else "")
    return f"{statistics.mean(xs):.3f} ± {statistics.stdev(xs):.3f}" if len(xs) > 1 else f"{xs[0]:.3f}"


def main():
    out = ["# Full OWASP Benchmark (1,478 cases, micro), samples 0-2", ""]
    for title, keep in (("All 1,478 cases", lambda t: True),
                        ("Held-out: 1,318 cases outside s40", lambda t: t not in S40)):
        out += [f"## {title}", "", "| method | samples | TPR | FPR | precision | F1 | FP per sample |",
                "|---|---|---|---|---|---|---|"]
        for name, rid in METHODS.items():
            runs = sorted({rid(k) for k in SAMPLES})
            ms_ = [metrics(r, keep) for r in runs
                   if (REPO / "results/processed/owasp" / r / "predictions.csv").exists()]
            col = lambda key: ms([m[key] for m in ms_])
            out.append(f"| {name} | {len(ms_)} | {col('TPR')} | {col('FPR')} | {col('precision')} | "
                       f"{col('F1')} | {', '.join(str(m['FP']) for m in ms_)} |")
        out.append("")
    text = "\n".join(out)
    (REPO / "results/processed/FULL.md").write_text(text)
    print(text)


if __name__ == "__main__":
    main()
