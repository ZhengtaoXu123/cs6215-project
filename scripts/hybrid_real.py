#!/usr/bin/env python3
"""Extension: tiered hybrid of N1 and N4 on the real projects, using N5 execution evidence.

H = all N1 findings  +  the N4 alarms whose N5 slice is faithful and verified
(the marker reaches the sink). Rationale: N1 is precise but misses cross-file flows; N4
finds every CVE but is noisy, so only its alarms must carry execution evidence.
No new LLM calls: uses the N5-real runs of samples 0-2 and the manual labels.
NOTE: the rule was designed after the labels were known (post-hoc analysis).

Also writes the N5-real slice status vs. label table (summed over samples).

  scripts/hybrid_real.py   -> results/processed/real/HYBRID.md
"""
import collections
import json
import pathlib
import statistics

REPO = pathlib.Path(__file__).resolve().parent.parent
M = "qwen3.6-35b"
SAMPLES = (0, 1, 2)
SUBJECTS = ("spark", "spark27", "jolokia")


def runs(k):
    n4 = f"n3-n2v1-{M}-ci-{M}-r0" if k == 0 else f"n3-n2v1-{M}-ci-r{k}-{M}-r{k}"
    return {"N1": f"n5-n1-{M}-r{k}-r{k}", "N4": f"n5-{n4}-r{k}"}


def items(k):
    labels = json.loads((REPO / "results/labels/real/labels.json").read_text())
    out = []
    for s in SUBJECTS:
        for m, run in runs(k).items():
            alarms = json.loads((REPO / f"results/processed/real/{s}/{run}/alarms.json").read_text())
            n5 = json.loads((REPO / f"results/raw/real/{s}/{run}/n5_results.json").read_text())
            assert len(alarms) == len(n5), (s, m, k)
            for a, r in zip(alarms, n5):
                lab = labels[f"{s}|{a['source']}|{a['sink']}"]
                out.append({"subject": s, "base": m, "status": r["status"], "cve": a["cve_hit"],
                            "tp": lab["label"] == "TP", "variant": lab["category"] == "cve-variant",
                            "reason": lab["reason"].split(" ")[0]})
    return out


def stats(xs):
    n, tp = len(xs), sum(i["tp"] for i in xs)
    var = sum(i["tp"] and i["variant"] for i in xs)
    det = len({i["subject"] for i in xs if i["cve"]})
    det_tp = len({i["subject"] for i in xs if i["cve"] and i["tp"]})
    return {"n": n, "tp": tp, "p": tp / n if n else 0.0, "pv": (tp - var) / n if n else 0.0, "det": det,
            "det_tp": det_tp}


def ms(xs, f="{:.2f}"):
    return f.format(statistics.mean(xs)) + " ± " + f.format(statistics.stdev(xs)) if len(xs) > 1 else f.format(xs[0])


def combos(xs):
    n1 = [i for i in xs if i["base"] == "N1"]
    n4 = [i for i in xs if i["base"] == "N4"]
    ver = lambda i: i["status"] == "verified"
    return {"N1": n1, "N4": n4, "N1 + N4": xs,
            "verified only (N1 + N4)": [i for i in xs if ver(i)],
            "H = N1 + verified N4": n1 + [i for i in n4 if ver(i)]}


def main():
    per = {k: items(k) for k in SAMPLES}
    out = ["# Tiered hybrid and N5-real status (samples 0-2, real projects)", "",
           "Items are reported items: N1 findings and N4 source-sink alarms are pooled without cross-method",
           "deduplication (\"+\" concatenates the lists), so precision is per reported item.", "",
           "| combination | items | TP | precision (variant = TP) | precision (variant = FP) | CVEs detected per sample | with a TP item |",
           "|---|---|---|---|---|---|---|"]
    for name in combos(per[0]):
        st = [stats(combos(per[k])[name]) for k in SAMPLES]
        out.append(f"| {name} | {ms([s['n'] for s in st], '{:.1f}')} | {ms([s['tp'] for s in st], '{:.1f}')} | "
                   f"{ms([s['p'] for s in st])} | {ms([s['pv'] for s in st])} | "
                   f"{', '.join(str(s['det']) + '/3' for s in st)} | "
                   f"{', '.join(str(s['det_tp']) + '/3' for s in st)} |")
    out += ["", "## Per sample", ""]
    for k in SAMPLES:
        for name, xs in combos(per[k]).items():
            s = stats(xs)
            out.append(f"- r{k} {name}: {s['n']} items, {s['tp']} TP, P {s['p']:.2f} / {s['pv']:.2f}, {s['det']}/3")
    out += ["", "## N5 slice status vs. label (TP / FP), summed over samples", "",
            "| base | items | verified | unfaithful | compile error | other | removed |", "|---|---|---|---|---|---|---|"]
    allx = [i for k in SAMPLES for i in per[k]]
    for b in ("N1", "N4"):
        xs = [i for i in allx if i["base"] == b]
        c = collections.Counter((i["status"], i["tp"]) for i in xs)
        f = lambda st: f"{c[(st, True)]} / {c[(st, False)]}"
        known = ("verified", "unfaithful", "compile_error", "refuted")
        other = sum(v for (st, _), v in c.items() if st not in known)
        out.append(f"| {b} | {len(xs)} | {f('verified')} | {f('unfaithful')} | {f('compile_error')} | "
                   f"{other} | {f('refuted')} |")
    out += ["", "Status values seen: " + str(collections.Counter(i["status"] for i in allx))]
    for k in SAMPLES:
        hyb = combos(per[k])["H = N1 + verified N4"]
        out.append(f"r{k} FPs kept by H: " + str(collections.Counter(
            f"{i['base']}:{i['reason']}" for i in hyb if not i["tp"])))
    text = "\n".join(out) + "\n"
    (REPO / "results/processed/real/HYBRID.md").write_text(text)
    print(text)


if __name__ == "__main__":
    main()
