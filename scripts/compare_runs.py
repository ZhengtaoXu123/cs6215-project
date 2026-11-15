#!/usr/bin/env python3
"""Side-by-side summary of scored OWASP runs (reads results/processed/owasp/*/metrics.csv).

  scripts/compare_runs.py                 # all scored runs
  scripts/compare_runs.py b0a-ci b0b-ci   # selected runs
Writes results/processed/owasp/COMPARISON.md.
"""
import csv
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
ROOT = REPO / "results/processed/owasp"


def load(run):
    rows = {r["category"]: r for r in csv.DictReader(open(ROOT / run / "metrics.csv"))}
    return rows


def main():
    runs = sys.argv[1:] or sorted(p.name for p in ROOT.iterdir()
                                  if (p / "metrics.csv").exists() and not p.name.endswith(("smoke", "diag")))
    cats = ["cmdi", "sqli", "pathtraver", "xss"]
    out = ["| run | " + " | ".join(f"{c} TPR/FPR" for c in cats)
           + " | micro TPR | micro FPR | micro prec | micro F1 | macro score | time(s) |",
           "|" + "---|" * (len(cats) + 7)]
    for run in runs:
        m = load(run)

        def f(k, c):
            return float(m[c][k]) if c in m and m[c].get(k) not in (None, "") else float("nan")
        cells = [f"{f('TPR', c):.2f}/{f('FPR', c):.2f}" for c in cats]
        out.append(f"| {run} | " + " | ".join(cells) +
                   f" | {f('TPR', 'micro'):.3f} | {f('FPR', 'micro'):.3f} | {f('precision', 'micro'):.3f}"
                   f" | {f('F1', 'micro'):.3f} | {f('score', 'macro'):.3f} | {f('wall_seconds', 'micro'):.0f} |")
    text = "\n".join(out)
    (ROOT / "COMPARISON.md").write_text(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
