"""Build leak-free source-code context for LLM prompts on OWASP Benchmark.

Leakage control (the model must not see ground truth or category hints that
the symbolic baseline does not get either):
  * all comments are stripped (license header, author, inline hints);
  * the @WebServlet URL (e.g. "/xss-00/BenchmarkTest00013") encodes the
    category and is rewritten to "/BenchmarkTestNNNNN";
  * nothing from expectedresults-*.csv or the scorecard is used.

Context = the test case file + the Benchmark helper code it references, which is
what a human auditor would open. Large helpers contribute only the methods the
test case calls. ThingFactory additionally brings Thing1/Thing2/ThingInterface
and thing.properties, because it chooses the implementation by reflection.
"""
from __future__ import annotations

import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
BENCH_SRC = REPO / "subjects/BenchmarkJava/src/main/java/org/owasp/benchmark"
BENCH_RES = REPO / "subjects/BenchmarkJava/src/main/resources"
TESTCODE = BENCH_SRC / "testcode"
HELPERS = BENCH_SRC / "helpers"

SMALL_HELPER_LINES = 120
REFLECTION_GROUPS = {
    "ThingFactory": ["ThingInterface", "Thing1", "Thing2"],
}
RESOURCE_FILES = {"ThingFactory": ["thing.properties"]}


def strip_comments(java: str, keep_lines=False) -> str:
    """Remove // and /* */ comments, keeping string/char literals intact.

    keep_lines=True keeps every newline (block comments become blank lines), so
    line i of the output is line i of the input; used for line-number mapping."""
    out, i, n = [], 0, len(java)
    while i < n:
        c = java[i]
        nxt = java[i + 1] if i + 1 < n else ""
        if c == '"' or c == "'":
            q, j = c, i + 1
            while j < n and java[j] != q:
                j += 2 if java[j] == "\\" else 1
            out.append(java[i:j + 1])
            i = j + 1
        elif c == "/" and nxt == "/":
            j = java.find("\n", i)
            i = n if j == -1 else j
        elif c == "/" and nxt == "*":
            j = java.find("*/", i + 2)
            end = n if j == -1 else j + 2
            if keep_lines:
                out.append("\n" * java.count("\n", i, end))
            i = end
        else:
            out.append(c)
            i += 1
    text = "".join(out)
    if keep_lines:
        return text
    text = re.sub(r"[ \t]+\n", "\n", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip() + "\n"


def sanitize_test(java: str) -> str:
    java = strip_comments(java)
    java = re.sub(r'@WebServlet\(value\s*=\s*"/[^"]*/(BenchmarkTest\d+)"\)',
                  r'@WebServlet(value = "/\1")', java)
    # dispatcher paths such as "/sqli-02/BenchmarkTest01004.html" also encode the category
    return re.sub(r'"/[a-z]+-\d+/(BenchmarkTest\d+\.html)"', r'"/\1"', java)


def extract_methods(java: str, names):
    """Return source of methods (any overload) whose name is in `names`."""
    found = []
    for name in names:
        for m in re.finditer(r"\n([ \t]*(?:public|private|protected|static|final|synchronized|\s)*"
                             r"[\w<>\[\],.? ]+\s+" + re.escape(name) + r"\s*\([^)]*\)[^{;]*)\{", java):
            start = m.start(1)
            depth, j = 0, m.end() - 1
            while j < len(java):
                if java[j] == "{":
                    depth += 1
                elif java[j] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            found.append(java[start:j + 1])
    return found


def helper_refs(test_src: str):
    """Helper classes referenced by a test case, and the member names it uses."""
    refs = {}
    for f in sorted(HELPERS.glob("*.java")):
        cls = f.stem
        if re.search(r"\b" + cls + r"\b", test_src):
            members = set(re.findall(r"\b" + cls + r"\s*\.\s*(\w+)\s*\(", test_src))
            refs[cls] = members
    # instance methods called on helper objects (e.g. scr.getTheParameter(...))
    return refs


def helper_context(refs):
    blocks, seen = [], set()
    queue = list(refs)
    for cls in list(refs):
        queue += REFLECTION_GROUPS.get(cls, [])
    for cls in queue:
        if cls in seen:
            continue
        seen.add(cls)
        f = HELPERS / f"{cls}.java"
        if not f.exists():
            continue
        src = strip_comments(f.read_text())
        if src.count("\n") <= SMALL_HELPER_LINES:
            blocks.append((f"helpers/{cls}.java", src))
        else:
            methods = extract_methods(src, sorted(refs.get(cls, ())))
            if methods:
                body = f"// (excerpt: methods of {cls} called by the servlet)\n" + "\n\n".join(methods) + "\n"
                blocks.append((f"helpers/{cls}.java (excerpt)", body))
        for res in RESOURCE_FILES.get(cls, []):
            rf = BENCH_RES / res
            if rf.exists():
                blocks.append((f"resources/{res}", rf.read_text()))
    return blocks


def owasp_context(test: str, with_line_numbers=False):
    """Return (prompt_text, meta) for one Benchmark test case."""
    raw = (TESTCODE / f"{test}.java").read_text()
    main = sanitize_test(raw)
    blocks = [(f"testcode/{test}.java", main)] + helper_context(helper_refs(main))
    parts = []
    for name, body in blocks:
        if with_line_numbers and name.startswith("testcode/"):
            body = "\n".join(f"{i:4d}| {l}" for i, l in enumerate(body.splitlines(), 1)) + "\n"
        parts.append(f"=== FILE: {name} ===\n{body}")
    text = "\n".join(parts)
    return text, {"files": [b[0] for b in blocks], "chars": len(text)}


def original_line_map(test: str):
    """Map sanitized-file line numbers back to original line numbers (by content)."""
    text = (TESTCODE / f"{test}.java").read_text()
    raw = strip_comments(text, keep_lines=True).splitlines()  # same numbering as the file
    san = sanitize_test(text).splitlines()
    mapping, j = {}, 0
    for i, line in enumerate(san, 1):
        key = line.strip()
        if not key:
            continue
        k = j
        while k < len(raw) and raw[k].strip() != key:
            k += 1
        if k < len(raw):  # rewritten lines (e.g. @WebServlet) have no match: skip them
            mapping[i] = k + 1
            j = k + 1
    return mapping
