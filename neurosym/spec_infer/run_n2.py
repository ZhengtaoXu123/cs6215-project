#!/usr/bin/env python3
"""N2: LLM-inferred taint specifications, validated symbolically, then run by Tai-e.

Pipeline:
 1. (symbolic) read the app's bytecode constant pools; resolve every referenced
    library method to its DECLARING class on the analysis classpath (the form
    Tai-e matches); drop references Tai-e cannot resolve either.
 2. (LLM) label the APIs in batches: source / sink(cwe, index) / transfer / none.
 3. (symbolic) validate each spec against the real signature: id exists, index
    in range, `result` only on non-void, `base` only on instance methods,
    `result[*]` only on array returns; transfers/sources whose target is
    declared java.lang.Object without a concrete `type` get type String
    ("repaired", counted), because untyped taint objects are dropped at casts.
 4. emit a Tai-e spec layer: <out>/common.yml + <out>/sinks/<cat>.yml.

The LLM never sees benchmark code or results, only API signatures.

  python3 -m neurosym.spec_infer.run_n2 --subject owasp
  scripts/run_owasp.py --variant b0a --extra build/specs/n2-<model>-r0 --run-id n2-<model>-r0-ci
"""
import argparse
import json
import pathlib
import time

from neurosym.cwe import CWE
from neurosym.llm_client import LLMClient, map_concurrent
from neurosym.owasp_io import REPO, model_slug
from neurosym.spec_infer.classfile import collect_library_apis_resolved
from neurosym import prompts

PROMPT = "n2_spec.v1"
BATCH = 40
JRE = REPO / "tools/tai-e/java-benchmarks/JREs/jre1.8"
SUBJECTS = {
    "owasp": {
        "class_dirs": [REPO / "subjects/BenchmarkJava/target/classes"],
        "app_prefixes": ["org.owasp.benchmark."],
        "classpath": [REPO / "subjects/BenchmarkJava/target/classes",
                      REPO / "subjects/BenchmarkJava/target/deps-provided/javaee-api-8.0.1.jar",
                      JRE / "rt.jar", JRE / "jce.jar", JRE / "jsse.jar"],
    },
}


def _add_real_subjects():
    import sys
    sys.path.insert(0, str(REPO / "scripts"))
    import real_subjects as rs
    for name, s in rs.SUBJECTS.items():
        dirs = rs.class_dirs(s)
        SUBJECTS[name] = {"class_dirs": dirs, "app_prefixes": s["app_prefixes"],
                          "classpath": [*dirs, *rs.api_jars(s),
                                        JRE / "rt.jar", JRE / "jce.jar", JRE / "jsse.jar"]}


_add_real_subjects()
# Not worth asking about: object lifecycle / reflection plumbing.
SKIP_NAMES = {"<clinit>", "hashCode", "equals", "getClass", "notify", "notifyAll", "wait",
              "close", "flush", "finalize"}


def build_batches(info, refs):
    apis = [s for s in sorted(info) if info[s]["name"] not in SKIP_NAMES]
    rows = [(i, s) for i, s in enumerate(apis)]
    return apis, [rows[k:k + BATCH] for k in range(0, len(rows), BATCH)]


def label_batch(client, batch, info, sample):
    lines = [f"{i} | {s} | {'static' if info[s]['static'] else 'instance'}" for i, s in batch]
    cwe_list = "\n".join(f"- {k}: {v['id']} {v['name']}" for k, v in CWE.items())
    msgs = prompts.messages(PROMPT, cwe_list=cwe_list, cwe_keys=", ".join(CWE),
                            apis="\n".join(lines))
    obj, rec = client.chat_json(msgs, temperature=0.0, max_tokens=8192, sample=sample,
                                tag=f"n2:{batch[0][0]}")
    specs = obj.get("specs") if isinstance(obj, dict) else None
    return {"specs": specs if isinstance(specs, list) else [],
            "parse_error": not isinstance(specs, list),
            "usage": rec.get("usage") or {}}


def _norm_index(v):
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.strip().isdigit():
        return int(v.strip())
    return v.strip() if isinstance(v, str) else v


def validate(spec, apis, info):
    """Return (normalized_spec | None, problem | None, repaired: bool)."""
    try:
        sig = apis[int(spec["id"])]
    except (KeyError, ValueError, IndexError, TypeError):
        return None, "bad_id", False
    m = info[sig]
    kind = spec.get("kind")
    nparams = len(m["params"])

    def ok_pos(p, allow_result=True, allow_array=False):
        if isinstance(p, int):
            return 0 <= p < nparams
        if p == "base":  # receiver; for <init> the object being constructed
            return not m["static"]
        if p == "result":
            return allow_result and m["ret"] != "void"
        if p == "result[*]":
            return allow_array and m["ret"].endswith("[]")
        return False

    def target_type(pos, given):
        """Concrete type for a taint object created at `pos`; repair Object targets."""
        declared = (m["ret"] if pos in ("result", "result[*]") else
                    m["class"] if pos == "base" else m["params"][pos])
        if pos == "result[*]":
            declared = declared[:-2]
        if given:
            return given, False
        if declared in ("java.lang.Object", "java.lang.CharSequence"):
            return "java.lang.String", True
        return None, False

    if kind == "source":
        idx = _norm_index(spec.get("index", "result"))
        if idx not in ("result", "result[*]") or not ok_pos(idx, allow_array=True):
            return None, "bad_source_index", False
        t, rep = target_type(idx, spec.get("type"))
        out = {"kind": "source", "method": sig, "index": idx}
        if t:
            out["type"] = t
        return out, None, rep
    if kind == "sink":
        idx = _norm_index(spec.get("index"))
        cwe = spec.get("cwe")
        if cwe not in CWE:
            return None, "bad_cwe", False
        if not (isinstance(idx, int) and ok_pos(idx)) and idx != "base":
            return None, "bad_sink_index", False
        if idx == "base" and m["static"]:
            return None, "bad_sink_index", False
        return {"kind": "sink", "method": sig, "index": idx, "cwe": cwe}, None, False
    if kind == "transfer":
        frm, to = _norm_index(spec.get("from")), _norm_index(spec.get("to"))
        if frm == to or frm == "result" or not ok_pos(frm, allow_result=False) or not ok_pos(to):
            return None, "bad_transfer_index", False
        if (frm == "base" or to == "base") and m["static"]:
            return None, "bad_transfer_index", False
        t, rep = target_type(to, spec.get("type"))
        out = {"kind": "transfer", "method": sig, "from": frm, "to": to}
        if t:
            out["type"] = t
        return out, None, rep
    if kind == "none":
        return None, None, False
    return None, "bad_kind", False


def yaml_line(d):
    return "  - {" + ", ".join(f"{k}: {json.dumps(v)}" for k, v in d.items()) + " }"


def emit(specs, out: pathlib.Path, header):
    out.mkdir(parents=True, exist_ok=True)
    (out / "sinks").mkdir(exist_ok=True)
    srcs = [{"kind": "call", "method": s["method"], "index": s["index"],
             **({"type": s["type"]} if "type" in s else {})}
            for s in specs if s["kind"] == "source"]
    trans = [{"method": s["method"], "from": s["from"], "to": s["to"],
              **({"type": s["type"]} if "type" in s else {})}
             for s in specs if s["kind"] == "transfer"]
    text = f"# {header}\n"
    if not srcs and not trans:
        text += "sources: []\n"
    if srcs:
        text += "sources:\n" + "\n".join(yaml_line(x) for x in srcs) + "\n"
    if trans:
        text += "transfers:\n" + "\n".join(yaml_line(x) for x in trans) + "\n"
    (out / "common.yml").write_text(text)
    for cat in CWE:
        sinks = [{"method": s["method"], "index": s["index"]}
                 for s in specs if s["kind"] == "sink" and s["cwe"] == cat]
        # an empty (comment-only) YAML document makes Tai-e crash: emit `sinks: []`
        body = (f"# {header}\nsinks:\n" + "\n".join(yaml_line(x) for x in sinks) + "\n"
                if sinks else f"# {header}\nsinks: []\n")
        (out / "sinks" / f"{cat}.yml").write_text(body)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--subject", default="owasp", choices=sorted(SUBJECTS))
    ap.add_argument("--sample", type=int, default=0)
    ap.add_argument("--model", default=None)
    ap.add_argument("--workers", type=int, default=None)
    a = ap.parse_args()

    subj = SUBJECTS[a.subject]
    t0 = time.time()
    refs, info, unresolved = collect_library_apis_resolved(
        subj["class_dirs"], subj["app_prefixes"], subj["classpath"])
    apis, batches = build_batches(info, refs)
    print(f"{len(apis)} candidate APIs ({len(info)} resolved, {len(unresolved)} unresolved owners), "
          f"{len(batches)} batches")

    client = LLMClient(model=a.model)
    run = f"n2-{a.subject}-{model_slug(client.model)}-r{a.sample}"
    results = map_concurrent(lambda b: label_batch(client, b, info, a.sample), batches,
                             max_workers=a.workers, progress_every=1, label="batch")

    kept, problems, repaired, raw = [], {}, 0, []
    seen = set()
    for r in results:
        if "error" in r:
            problems["llm_error"] = problems.get("llm_error", 0) + 1
            continue
        if r["parse_error"]:
            problems["parse_error"] = problems.get("parse_error", 0) + 1
        for spec in r["specs"]:
            raw.append(spec)
            if not isinstance(spec, dict):
                problems["bad_entry"] = problems.get("bad_entry", 0) + 1
                continue
            norm, prob, rep = validate(spec, apis, info)
            if prob:
                problems[prob] = problems.get(prob, 0) + 1
            if norm:
                key = json.dumps(norm, sort_keys=True)
                if key not in seen:
                    seen.add(key)
                    kept.append(norm)
                    repaired += rep

    spec_dir = REPO / "build/specs" / run
    emit(kept, spec_dir, f"N2 LLM-inferred specs ({client.model}, prompt {PROMPT}, sample {a.sample})")
    rec_dir = REPO / "results/raw/specs" / run
    rec_dir.mkdir(parents=True, exist_ok=True)
    summary = {
        "subject": a.subject, "model": client.model, "prompt": PROMPT, "sample": a.sample,
        "n_candidate_apis": len(apis), "n_batches": len(batches),
        "n_raw_specs": len(raw), "n_valid_specs": len(kept), "n_repaired_type": repaired,
        "problems": problems,
        "by_kind": {k: sum(s["kind"] == k for s in kept) for k in ("source", "sink", "transfer")},
        "sinks_by_cwe": {c: sum(s["kind"] == "sink" and s["cwe"] == c for s in kept) for c in CWE},
        "llm": dict(client.stats), "wall_seconds": round(time.time() - t0, 2),
        "dry_run": client.dry_run,
    }
    (rec_dir / "candidates.json").write_text(json.dumps(
        [{"id": i, "sig": s, "refs": refs[s], **info[s]} for i, s in enumerate(apis)], indent=1))
    (rec_dir / "raw_specs.json").write_text(json.dumps(raw, indent=1))
    (rec_dir / "valid_specs.json").write_text(json.dumps(kept, indent=1))
    (rec_dir / "summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1))
    print(f"spec layer: {spec_dir}")


if __name__ == "__main__":
    main()
