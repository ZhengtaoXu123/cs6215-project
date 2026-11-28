#!/usr/bin/env python3
"""Extension: tiered hybrid of N1 and N4 on the real projects, using N5 execution evidence.

H = all N1 findings  +  the N4 alarms whose N5 slice is faithful and verified
(the marker reaches the sink). Rationale: N1 is precise but misses cross-file flows; N4
finds every CVE but is noisy, so only its alarms must carry execution evidence.
No new LLM calls: uses the sample-0 N5 runs and the manual labels.
NOTE: the rule was designed after the labels were known (post-hoc analysis).

  scripts/hybrid_real.py   -> results/processed/real/HYBRID.md
"""
import collections
import json
import pathlib

REPO = pathlib.Path(__file__).resolve().parent.parent
M = "qwen3.6-35b"
RUNS = {"N1": f"n5-n1-{M}-r0-r0", "N4": f"n5-n3-n2v1-{M}-ci-{M}-r0-r0"}
SUBJECTS = ("spark", "spark27", "jolokia")


def items():
    labels = json.loads((REPO / "results/labels/real/labels.json").read_text())
    out = []
    for s in SUBJECTS:
        for m, run in RUNS.items():
            alarms = json.loads((REPO / f"results/processed/real/{s}/{run}/alarms.json").read_text())
            n5 = json.loads((REPO / f"results/raw/real/{s}/{run}/n5_results.json").read_text())
            assert len(alarms) == len(n5), (s, m)
            for a, r in zip(alarms, n5):
                lab = labels[f"{s}|{a['source']}|{a['sink']}"]
                out.append({"subject": s, "base": m, "status": r["status"], "cve": a["cve_hit"],
                            "tp": lab["label"] == "TP", "variant": lab["category"] == "cve-variant",
                            "category": lab["category"], "reason": lab["reason"].split(" ")[0]})
    return out


def row(name, xs):
    n, tp = len(xs), sum(i["tp"] for i in xs)
    var = sum(i["tp"] and i["variant"] for i in xs)
    det = sorted({i["subject"] for i in xs if i["cve"]})
    return (f"| {name} | {n} | {tp} | {tp / n:.2f} | {(tp - var) / n:.2f} | {len(det)}/3 "
            f"({', '.join(det)}) |")


def main():
    xs = items()
    n1 = [i for i in xs if i["base"] == "N1"]
    n4 = [i for i in xs if i["base"] == "N4"]
    ver = lambda i: i["status"] == "verified"
    hyb = n1 + [i for i in n4 if ver(i)]
    out = ["# Tiered hybrid (sample 0, real projects)", "",
           "| combination | items | TP | precision (variant = TP) | precision (variant = FP) | CVEs detected |",
           "|---|---|---|---|---|---|",
           row("N1", n1), row("N4", n4), row("N1 + N4", xs),
           row("N4, verified only", [i for i in n4 if ver(i)]),
           row("verified only (N1 + N4)", [i for i in xs if ver(i)]),
           row("**H = N1 + verified N4**", hyb), "",
           "N4 alarms dropped by H: " + str(collections.Counter(
               "TP" if i["tp"] else "FP" for i in n4 if not ver(i))),
           "FPs kept by H: " + str(collections.Counter(
               f"{i['base']}:{i['reason']}" for i in hyb if not i["tp"]))]
    text = "\n".join(out) + "\n"
    (REPO / "results/processed/real/HYBRID.md").write_text(text)
    print(text)


if __name__ == "__main__":
    main()
