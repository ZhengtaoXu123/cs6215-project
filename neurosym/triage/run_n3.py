#!/usr/bin/env python3
"""N3: LLM triage of Tai-e alarms (Tai-e + LLM-Triage).

Takes a scored Tai-e run (e.g. b0c-ci). For every test case that Tai-e flags
(flows attributed with the same rule as scripts/score_owasp.py), the LLM gets
the reported flow(s) -- source and sink statements mapped onto the shown code --
plus the servlet and referenced helper code, and keeps or drops the alarm.
Cases Tai-e does not flag stay negative: N3 can only remove alarms.

  python3 -m neurosym.triage.run_n3 --base b0c-ci --per-category 40
Output run id: n3-<base>-<model>-<subset>-r<sample>
"""
import argparse
import json
import pathlib
import sys
import time

from neurosym.context import TESTCODE, original_line_map, owasp_context, sanitize_test
from neurosym.cwe import CWE, UNTRUSTED
from neurosym.llm_client import LLMClient, map_concurrent
from neurosym.owasp_io import CATEGORIES, REPO, cases_by_category, model_slug, subset_name, write_run
from neurosym import prompts

sys.path.insert(0, str(REPO / "scripts"))
from score_owasp import HELPERS, attributed_flows  # noqa: E402

PROMPT = "n3_triage.v1"
MAX_FLOWS = 8


def describe_flows(test, flows):
    """Human-readable flow list using the line numbers of the code shown to the LLM."""
    san_lines = sanitize_test((TESTCODE / f"{test}.java").read_text()).splitlines()
    orig2san = {o: s for s, o in original_line_map(test).items()}

    def where(point):
        cls = point.get("class", "")
        line = point.get("line")
        if cls.startswith(HELPERS):
            short = cls[len(HELPERS):]
            return f"in helpers/{short}.java, method {point['method']}: `{point.get('stmt')}`"
        s = orig2san.get(line)
        if s:
            return f"servlet line {s}: `{san_lines[s - 1].strip()}`"
        return f"servlet (original line {line}): `{point.get('stmt')}`"

    seen, out = set(), []
    for f in flows:
        key = (f["source"].get("raw"), f["sink"].get("line"))
        if key in seen:
            continue
        seen.add(key)
        out.append(f"- source {where(f['source'])}\n  sink   {where(f['sink'])}")
        if len(out) == MAX_FLOWS:
            break
    return "\n".join(out), len(seen)


def triage(client, test, cat, flows, sample):
    code, cmeta = owasp_context(test, with_line_numbers=True)
    c = CWE[cat]
    flow_text, n_distinct = describe_flows(test, flows)
    msgs = prompts.messages(PROMPT, cwe_id=c["id"], cwe_name=c["name"], cwe_desc=c["desc"],
                            untrusted=UNTRUSTED, flows=flow_text, code=code)
    obj, rec = client.chat_json(msgs, temperature=0.0, max_tokens=4096, sample=sample,
                                tag=f"n3:{test}")
    usage = rec.get("usage") or {}
    base = {"taie_flows": len(flows), "taie_distinct_flows": n_distinct,
            "prompt_tokens": usage.get("prompt_tokens"),
            "completion_tokens": usage.get("completion_tokens"),
            "latency_s": rec.get("latency_s"), "cached": rec.get("cached")}
    if not isinstance(obj, dict) or not isinstance(obj.get("true_positive"), bool):
        # Unparseable verdict: keep the Tai-e alarm (conservative), record it.
        return {**base, "pred": True, "parse_error": True, "raw": rec.get("content", "")[:2000]}
    return {**base, "pred": obj["true_positive"], "confidence": obj.get("confidence"),
            "reason": obj.get("reason"), "analysis": obj.get("analysis")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True, help="Tai-e run id under results/raw/owasp/, e.g. b0c-ci")
    ap.add_argument("--categories", default=",".join(CATEGORIES))
    ap.add_argument("--tests", default="")
    ap.add_argument("--per-category", type=int, default=40)
    ap.add_argument("--sample", type=int, default=0)
    ap.add_argument("--model", default=None)
    ap.add_argument("--workers", type=int, default=None)
    a = ap.parse_args()

    client = LLMClient(model=a.model)
    tests = {t for t in a.tests.split(",") if t}
    sel = cases_by_category(a.categories.split(","), tests, a.per_category)
    run_id = (f"n3-{a.base}-{model_slug(client.model)}-"
              f"{'custom' if tests else subset_name(a.per_category)}-r{a.sample}")
    print(f"run {run_id} ({client.model}, prompt {PROMPT})")
    for cat, cases in sel.items():
        base_dir = REPO / "results/raw/owasp" / a.base / cat
        flows = json.loads((base_dir / "flows.json").read_text())
        by_test = attributed_flows(flows)
        flagged = [t for t in cases if t in by_test]
        before = dict(client.stats)
        t0 = time.time()
        res = map_concurrent(lambda t: triage(client, t, cat, by_test[t], a.sample), flagged,
                             max_workers=a.workers, label=cat)
        preds = {t: {"pred": False, "taie_flows": 0} for t in cases}
        for t, r in zip(flagged, res):
            preds[t] = r if "pred" in r else {"pred": True, "error": r.get("error")}
        delta = {k: client.stats[k] - before[k] for k in client.stats}
        base_meta = json.loads((base_dir / "meta.json").read_text())
        meta = {"method": "N3", "base_run": a.base, "prompt": PROMPT, "model": client.model,
                "sample": a.sample, "n_triaged": len(flagged),
                "taie_wall_seconds": base_meta["wall_seconds"],
                "wall_seconds": round(time.time() - t0 + base_meta["wall_seconds"], 2),
                "llm": delta, "errors": sum("error" in p for p in preds.values()),
                "parse_errors": sum(bool(p.get("parse_error")) for p in preds.values()),
                "timed_out": base_meta.get("timed_out", False), "dry_run": client.dry_run}
        write_run(run_id, cat, preds, meta)
        kept = sum(preds[t]["pred"] for t in flagged)
        print(f"  {cat}: {len(cases)} cases, Tai-e flagged {len(flagged)}, kept {kept}, "
              f"errors {meta['errors']}, parse_errors {meta['parse_errors']}, "
              f"tokens {delta['prompt_tokens']}+{delta['completion_tokens']}")
    print(f"done: {run_id}")


if __name__ == "__main__":
    main()
