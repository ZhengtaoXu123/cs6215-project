#!/usr/bin/env python3
"""N1: pure-LLM detector (no symbolic analysis). Reference point for the study.

For every test case, the LLM sees the servlet (+ referenced helper code) and the
target CWE, and answers vulnerable / not vulnerable in JSON.

  python3 -m neurosym.pure_llm.run_n1 --per-category 40            # stratified subset
  python3 -m neurosym.pure_llm.run_n1 --per-category 0 --sample 1   # full set, 2nd repetition
Output run id: n1-<model>-<subset>-r<sample>
"""
import argparse
import time

from neurosym.context import owasp_context
from neurosym.cwe import CWE, UNTRUSTED
from neurosym.llm_client import LLMClient, map_concurrent
from neurosym.owasp_io import CATEGORIES, cases_by_category, model_slug, subset_name, write_run
from neurosym import prompts

PROMPT = "n1_detect.v1"


def analyze(client, test, cat, sample):
    code, cmeta = owasp_context(test, with_line_numbers=True)
    c = CWE[cat]
    msgs = prompts.messages(PROMPT, cwe_id=c["id"], cwe_name=c["name"], cwe_desc=c["desc"],
                            untrusted=UNTRUSTED, code=code)
    obj, rec = client.chat_json(msgs, temperature=0.0, max_tokens=4096, sample=sample,
                                tag=f"n1:{test}")
    usage = rec.get("usage") or {}
    if not isinstance(obj, dict) or not isinstance(obj.get("vulnerable"), bool):
        # unparseable / malformed -> count as "not reported" and keep the evidence
        return {"pred": False, "parse_error": True, "raw": rec.get("content", "")[:2000],
                "prompt_tokens": usage.get("prompt_tokens"),
                "completion_tokens": usage.get("completion_tokens")}
    return {"pred": obj["vulnerable"], "confidence": obj.get("confidence"),
            "source_line": obj.get("source_line"), "sink_line": obj.get("sink_line"),
            "analysis": obj.get("analysis"), "context_files": cmeta["files"],
            "prompt_tokens": usage.get("prompt_tokens"),
            "completion_tokens": usage.get("completion_tokens"),
            "latency_s": rec.get("latency_s"), "cached": rec.get("cached")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--categories", default=",".join(CATEGORIES))
    ap.add_argument("--tests", default="")
    ap.add_argument("--per-category", type=int, default=40,
                    help="stratified sample size per category (0 = all cases)")
    ap.add_argument("--sample", type=int, default=0, help="repetition index (cache key)")
    ap.add_argument("--model", default=None)
    ap.add_argument("--workers", type=int, default=None)
    a = ap.parse_args()

    client = LLMClient(model=a.model)
    tests = {t for t in a.tests.split(",") if t}
    sel = cases_by_category(a.categories.split(","), tests, a.per_category)
    run_id = f"n1-{model_slug(client.model)}-{'custom' if tests else subset_name(a.per_category)}-r{a.sample}"
    print(f"run {run_id} ({client.model}, prompt {PROMPT})")
    for cat, cases in sel.items():
        before = dict(client.stats)
        t0 = time.time()
        res = map_concurrent(lambda t: analyze(client, t, cat, a.sample), cases,
                             max_workers=a.workers, label=cat)
        preds = {}
        for t, r in zip(cases, res):
            preds[t] = r if "pred" in r else {"pred": False, "error": r.get("error")}
        delta = {k: client.stats[k] - before[k] for k in client.stats}
        meta = {"method": "N1", "prompt": PROMPT, "model": client.model, "sample": a.sample,
                "wall_seconds": round(time.time() - t0, 2), "llm": delta,
                "errors": sum("error" in p for p in preds.values()),
                "parse_errors": sum(bool(p.get("parse_error")) for p in preds.values()),
                "timed_out": False, "dry_run": client.dry_run}
        write_run(run_id, cat, preds, meta)
        print(f"  {cat}: {len(cases)} cases, flagged {sum(p['pred'] for p in preds.values())}, "
              f"errors {meta['errors']}, parse_errors {meta['parse_errors']}, "
              f"tokens {delta['prompt_tokens']}+{delta['completion_tokens']}, {meta['wall_seconds']:.0f}s")
    print(f"done: {run_id}")


if __name__ == "__main__":
    main()
