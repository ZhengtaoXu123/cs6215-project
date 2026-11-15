#!/usr/bin/env python3
"""Score an OWASP Benchmark run against expectedresults-1.2.csv.

A test case T of category C is predicted VULNERABLE iff the run for C reports
at least one flow attributed to T (Tai-e runs: flows.json), or iff the method
says so directly (LLM-based runs: predictions.json, {test: {"pred": bool}}).

Attribution rules (--rule):
  same-class (default)  sink inside T's class (incl. nested classes) AND source either
                        inside T's class, or inside a Benchmark helper class that T's
                        source code references (e.g. SeparateClassRequest.getTheParameter
                        wraps request.getParameter).
                        Benchmark test cases are independent servlets, so a flow whose
                        source is in another test case, or in a helper T never uses, is an
                        analysis artifact: taint merged through shared static/JDK code.
                        (Measured: ~60% of helper-sourced flags came from tests that never
                        reference the helper, under both cs:ci and cs:1-obj.)
  sink-class            sink inside T's class, source anywhere. Shows how much those
                        cross-test artifacts would inflate the results.

Outputs results/processed/owasp/<run_id>/{predictions.csv, metrics.csv, metrics.md}
and prints the Markdown table.

Metrics follow the OWASP Benchmark scorecard: per-category TPR, FPR and
score = TPR - FPR, plus precision / F1; "overall" rows give the micro sum and
the macro (per-category) average used by the official scorecard.
"""
import argparse
import csv
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from gen_owasp_harness import load_cases  # noqa: E402
from taint_config import CATEGORIES  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
EXPECTED = REPO / "subjects/BenchmarkJava/expectedresults-1.2.csv"
PKG = "org.owasp.benchmark.testcode."
HELPERS = "org.owasp.benchmark.helpers."
TESTSRC = REPO / "subjects/BenchmarkJava/src/main/java/org/owasp/benchmark/testcode"
_src_cache = {}


def references_helper(test, helper_outer_class):
    """True if test T's source file mentions the helper class by simple name."""
    if test not in _src_cache:
        f = TESTSRC / f"{test}.java"
        _src_cache[test] = f.read_text() if f.exists() else ""
    simple = helper_outer_class.rsplit(".", 1)[-1]
    return simple in _src_cache[test]


def attributed_flows(flows, rule="same-class"):
    """{test: [flow, ...]} for flows attributed to a test case under `rule`."""
    out = {}
    for f in flows:
        if "unparsed" in f:
            continue
        sink = f["sink"].get("outer_class", "")
        src = f["source"].get("outer_class", "")
        if not sink.startswith(PKG):
            continue
        name = sink[len(PKG):]
        if rule == "same-class" and src != sink and not (
                src.startswith(HELPERS) and references_helper(name, src)):
            continue
        out.setdefault(name, []).append(f)
    return out


def attributed_tests(flows, rule):
    return {t: len(fl) for t, fl in attributed_flows(flows, rule).items()}


def metrics(rows):
    tp = sum(r["label"] and r["pred"] for r in rows)
    fp = sum((not r["label"]) and r["pred"] for r in rows)
    fn = sum(r["label"] and not r["pred"] for r in rows)
    tn = sum((not r["label"]) and not r["pred"] for r in rows)
    tpr = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    prec = tp / (tp + fp) if tp + fp else 0.0
    f1 = 2 * prec * tpr / (prec + tpr) if prec + tpr else 0.0
    return dict(n=len(rows), TP=tp, FP=fp, FN=fn, TN=tn,
                TPR=tpr, FPR=fpr, score=tpr - fpr, precision=prec, F1=f1)


def score(run_dir, rule, tests=None):
    rows, per_cat = [], {}
    for cat in CATEGORIES:
        cdir = run_dir / cat
        if (cdir / "predictions.json").exists():
            # LLM-based methods write per-test predictions directly
            preds = json.loads((cdir / "predictions.json").read_text())
            hits = {t: 1 for t, p in preds.items() if p.get("pred")}
        elif (cdir / "flows.json").exists():
            hits = attributed_tests(json.loads((cdir / "flows.json").read_text()), rule)
        else:
            continue
        meta = json.loads((cdir / "meta.json").read_text())
        keep = set(meta["cases"]) if tests is None else set(meta["cases"]) & set(tests.get(cat, []))
        cases = load_cases(EXPECTED, {cat}, keep, 0)
        crow = []
        for name, _, label, cwe in cases:
            r = dict(test=name, category=cat, cwe=cwe, label=label,
                     pred=name in hits, n_flows=hits.get(name, 0))
            crow.append(r)
        rows += crow
        m = metrics(crow)
        llm = meta.get("llm") or {}
        m.update(wall_seconds=meta["wall_seconds"], timed_out=meta.get("timed_out", False),
                 prompt_tokens=llm.get("prompt_tokens", 0), completion_tokens=llm.get("completion_tokens", 0),
                 llm_calls=llm.get("calls", 0) + llm.get("cache_hits", 0))
        per_cat[cat] = m
    if not rows:
        raise SystemExit(f"no category results under {run_dir}")
    micro = metrics(rows)
    micro["wall_seconds"] = round(sum(m["wall_seconds"] for m in per_cat.values()), 2)
    micro["timed_out"] = any(m["timed_out"] for m in per_cat.values())
    for k in ("prompt_tokens", "completion_tokens", "llm_calls"):
        micro[k] = sum(m[k] for m in per_cat.values())
    macro = {k: sum(m[k] for m in per_cat.values()) / len(per_cat)
             for k in ("TPR", "FPR", "score", "precision", "F1")}
    return rows, per_cat, micro, macro


def fmt_table(run_id, rule, per_cat, micro, macro):
    head = "| category | n | TP | FP | FN | TN | TPR | FPR | score | prec | F1 | time(s) |"
    lines = [f"**{run_id}** (rule: {rule})", "", head, "|" + "---|" * 12]

    def line(name, m):
        flag = " ⏱" if m.get("timed_out") else ""
        return (f"| {name} | {m['n']} | {m['TP']} | {m['FP']} | {m['FN']} | {m['TN']} | "
                f"{m['TPR']:.3f} | {m['FPR']:.3f} | {m['score']:.3f} | {m['precision']:.3f} | "
                f"{m['F1']:.3f} | {m['wall_seconds']:.0f}{flag} |")
    for cat, m in per_cat.items():
        lines.append(line(cat, m))
    lines.append(line("**micro**", micro))
    lines.append(f"| **macro** | | | | | | {macro['TPR']:.3f} | {macro['FPR']:.3f} | "
                 f"{macro['score']:.3f} | {macro['precision']:.3f} | {macro['F1']:.3f} | |")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run_id", help="directory name under results/raw/owasp/")
    ap.add_argument("--rule", default="same-class", choices=["same-class", "sink-class"])
    ap.add_argument("--per-category", type=int, default=0,
                    help="score only the fixed stratified subset used by the LLM runs "
                         "(output dir <run>@s<N>; time column is still the full run's)")
    a = ap.parse_args()
    run_dir = REPO / "results/raw/owasp" / a.run_id
    tests = None
    if a.per_category:
        sys.path.insert(0, str(REPO))
        from neurosym.owasp_io import cases_by_category
        tests = cases_by_category(CATEGORIES, None, a.per_category)
    rows, per_cat, micro, macro = score(run_dir, a.rule, tests)

    name = a.run_id + (f"@s{a.per_category}" if a.per_category else "")
    out = REPO / "results/processed/owasp" / name
    out.mkdir(parents=True, exist_ok=True)
    suffix = "" if a.rule == "same-class" else f"-{a.rule}"
    with open(out / f"predictions{suffix}.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    with open(out / f"metrics{suffix}.csv", "w", newline="") as f:
        keys = ["category", "n", "TP", "FP", "FN", "TN", "TPR", "FPR", "score",
                "precision", "F1", "wall_seconds", "timed_out",
                "prompt_tokens", "completion_tokens", "llm_calls"]
        w = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore")
        w.writeheader()
        for cat, m in per_cat.items():
            w.writerow({"category": cat, **m})
        w.writerow({"category": "micro", **micro})
        w.writerow({"category": "macro", **macro})
    table = fmt_table(name, a.rule, per_cat, micro, macro)
    (out / f"metrics{suffix}.md").write_text(table + "\n")
    print(table)


if __name__ == "__main__":
    main()
