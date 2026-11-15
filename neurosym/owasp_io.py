"""Shared helpers for LLM runs on OWASP Benchmark: case selection and result I/O.

Every method writes, per category, results/raw/owasp/<run_id>/<category>/:
  predictions.json  {test: {"pred": bool, ...details}}
  meta.json         run configuration, LLM usage, wall time
which scripts/score_owasp.py scores exactly like Tai-e runs.
"""
import csv
import json
import pathlib
import random
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
EXPECTED = REPO / "subjects/BenchmarkJava/expectedresults-1.2.csv"
CATEGORIES = ("cmdi", "sqli", "pathtraver", "xss")


def cases_by_category(categories=CATEGORIES, tests=None, per_category=0, seed=6215):
    """{cat: [test,...]}. per_category>0 draws a label-stratified random sample
    (half true / half false when possible) with a fixed seed, so every method
    is evaluated on exactly the same subset."""
    rows = {}
    for r in csv.reader(open(EXPECTED)):
        if not r or r[0].startswith("#") or r[1] not in categories:
            continue
        if tests and r[0] not in tests:
            continue
        rows.setdefault(r[1], []).append((r[0], r[2] == "true"))
    out = {}
    for cat, lst in rows.items():
        if per_category and per_category < len(lst):
            rng = random.Random(f"{seed}:{cat}")
            pos = [t for t, l in lst if l]
            neg = [t for t, l in lst if not l]
            k_pos = min(len(pos), per_category // 2)
            k_neg = min(len(neg), per_category - k_pos)
            pick = rng.sample(pos, k_pos) + rng.sample(neg, k_neg)
            out[cat] = sorted(pick)
        else:
            out[cat] = sorted(t for t, _ in lst)
    return out


def subset_name(per_category):
    return f"s{per_category}" if per_category else "full"


def write_run(run_id, cat, predictions, meta):
    d = REPO / "results/raw/owasp" / run_id / cat
    d.mkdir(parents=True, exist_ok=True)
    (d / "predictions.json").write_text(json.dumps(predictions, indent=1, sort_keys=True))
    meta = dict(meta, cases=sorted(predictions), n_cases=len(predictions))
    (d / "meta.json").write_text(json.dumps(meta, indent=1))
    return d


def model_slug(model):
    return re.sub(r"[^A-Za-z0-9.]+", "-", model.split("/")[-1]).strip("-").lower()
