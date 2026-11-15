#!/usr/bin/env python3
"""Parse Tai-e `TaintFlow{...}` lines into structured records.

Line shapes (from Tai-e's SourcePoint / SinkPoint toString):
  call source : <C: sig>[i@Ln] stmt/INDEX
  field source: <C: sig> [i@Ln] stmt            (note the space, no /INDEX)
  param source: <C: sig>/INDEX
  sink        : <C: sig>[i@Ln] stmt/INDEX
"""
import json
import re
import sys

# Method signatures may contain '<init>' / '<clinit>', so a signature ends at the
# first '>' that is followed by a statement position, '/INDEX', or end of text.
SIG_END = r">(?=\s*\[\d+@L-?\d+\]|/|$)"
FLOW = re.compile(r"^TaintFlow\{(?P<src>.*?) -> (?P<sink><[^:<>]+: .*?" + SIG_END + r".*)\}$")
POINT = re.compile(
    r"^<(?P<cls>[^:<>]+): (?P<sig>.*?)" + SIG_END +
    r"(?:\s*\[(?P<idx>\d+)@L(?P<line>-?\d+)\] (?P<stmt>.*?))?"
    r"(?:/(?P<index>[\w.\[\]*]+))?$"
)


def parse_point(text):
    m = POINT.match(text.strip())
    if not m:
        return {"raw": text}
    d = m.groupdict()
    return {
        "class": d["cls"],
        "outer_class": d["cls"].split("$")[0],
        "method": f"<{d['cls']}: {d['sig']}>",
        "line": int(d["line"]) if d["line"] else None,
        "stmt": d["stmt"],
        "index": d["index"],
        "raw": text,
    }


def parse_flows(log_text):
    flows = []
    for line in log_text.splitlines():
        line = line.strip()
        if not line.startswith("TaintFlow{"):
            continue
        m = FLOW.match(line)
        if not m:
            flows.append({"unparsed": line})
            continue
        flows.append({"source": parse_point(m["src"]), "sink": parse_point(m["sink"])})
    return flows


def detected_count(log_text):
    m = re.search(r"^Detected (\d+) taint flow", log_text, re.M)
    return int(m.group(1)) if m else None


if __name__ == "__main__":
    text = open(sys.argv[1]).read()
    fl = parse_flows(text)
    bad = sum("unparsed" in f for f in fl)
    print(json.dumps({"detected": detected_count(text), "parsed": len(fl) - bad, "unparsed": bad}))
