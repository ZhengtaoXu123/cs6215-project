#!/usr/bin/env python3
"""N1 on real projects: pure-LLM, file-by-file (no symbolic analysis, no localization).

Every main-code source file of the subject is sent on its own (comments stripped,
original line numbers kept) with the target CWE; the LLM lists vulnerable methods.
This is the most generous pure-LLM setting that fits a context window: the model
sees all code, but never more than one file at a time.

  python3 -m neurosym.pure_llm.run_n1_real spark
Output: results/raw/real/<subject>/n1-<model>-r<sample>/{findings.json, meta.json}
Scored by scripts/score_real.py (finding = alarm; CVE hit = finding in a fixed method).
"""
import argparse
import json
import sys
import time

from neurosym.context import strip_comments
from neurosym.cwe import CWE
from neurosym.llm_client import LLMClient, map_concurrent
from neurosym.owasp_io import REPO, model_slug
from neurosym.triage.run_n3_real import KIND
from neurosym import prompts

sys.path.insert(0, str(REPO / "scripts"))
import real_subjects as rs  # noqa: E402

PROMPT = "n1_real.v1"
MAX_LINES = 1500


def files(subj):
    out = []
    for root in rs.source_roots(subj):
        for p in sorted(root.rglob("*.java")):
            if p.name == "package-info.java":
                continue
            out.append((root, p))
    return out


def analyze(client, name, subj, root, path, sample):
    src = strip_comments(path.read_text(errors="replace"), keep_lines=True)
    lines = src.splitlines()
    if not any(l.strip() for l in lines):
        return {"findings": [], "skipped": "empty"}
    shown = [f"{i:5d}| {l}" for i, l in enumerate(lines[:MAX_LINES], 1) if l.strip()]
    if len(lines) > MAX_LINES:
        shown.append("   ... (truncated)")
    c = CWE[subj["category"]]
    rel = str(path.relative_to(rs.REAL / subj["slug"]))
    msgs = prompts.messages(PROMPT, cwe_id=c["id"], cwe_name=c["name"], cwe_desc=c["desc"],
                            project=subj["slug"].split("_CVE")[0].replace("__", "/"),
                            project_kind=KIND.get(name, "Java project"), file=rel,
                            code="\n".join(shown))
    obj, rec = client.chat_json(msgs, temperature=0.0, max_tokens=4096, sample=sample,
                                tag=f"n1r:{name}:{rel}")
    usage = rec.get("usage") or {}
    finds = obj.get("findings") if isinstance(obj, dict) else None
    cls = str(path.relative_to(root))[:-len(".java")].replace("/", ".")
    return {"file": rel, "class": cls, "findings": finds if isinstance(finds, list) else [],
            "parse_error": not isinstance(finds, list),
            "prompt_tokens": usage.get("prompt_tokens"), "completion_tokens": usage.get("completion_tokens")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("subject", choices=sorted(rs.SUBJECTS))
    ap.add_argument("--sample", type=int, default=0)
    ap.add_argument("--model", default=None)
    ap.add_argument("--workers", type=int, default=None)
    a = ap.parse_args()
    subj = rs.SUBJECTS[a.subject]
    client = LLMClient(model=a.model)
    fs = files(subj)
    t0 = time.time()
    res = map_concurrent(lambda rp: analyze(client, a.subject, subj, rp[0], rp[1], a.sample), fs,
                         max_workers=a.workers, progress_every=20, label=a.subject)
    res = [r if "findings" in r else {"findings": [], "error": r.get("error")} for r in res]
    run = f"n1-{model_slug(client.model)}-r{a.sample}"
    out = REPO / "results/raw/real" / a.subject / run
    out.mkdir(parents=True, exist_ok=True)
    (out / "findings.json").write_text(json.dumps(res, indent=1))
    meta = {"method": "N1-real", "prompt": PROMPT, "model": client.model, "sample": a.sample,
            "n_files": len(fs), "wall_seconds": round(time.time() - t0, 2),
            "llm": dict(client.stats), "parse_errors": sum(bool(r.get("parse_error")) for r in res),
            "dry_run": client.dry_run}
    (out / "meta.json").write_text(json.dumps(meta, indent=1))
    print(f"{run}: {len(fs)} files, {sum(len(r['findings']) for r in res)} findings, "
          f"{meta['parse_errors']} parse errors")


if __name__ == "__main__":
    main()
