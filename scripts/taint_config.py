#!/usr/bin/env python3
"""Assemble a Tai-e taint-config directory for one (variant, CWE category).

Every variant = shared layers (sources, transfers, call-site-mode) + sinks of ONE
category. Running Tai-e once per category means every reported flow is
attributed to that category without having to recover the sink signature from
Tai-e's output.

Variants:
  b0a  Tai-e official commonly-used-taint-config (injection part only)
  b0b  b0a + hand-written specs in baseline/configs/taint/b0b-extra/ (a priori, frozen)
  b0c  b0b + baseline/configs/taint/b0c-extra/ (fixes from the FN diagnosis of b0b
       on OWASP; tuned on the benchmark, i.e. optimistic)
  Extra layers (e.g. LLM-inferred specs) can be appended with --extra DIR; a
  layer dir may contain common .yml files and a sinks/<category>.yml file.
"""
import argparse
import pathlib
import shutil

REPO = pathlib.Path(__file__).resolve().parent.parent
OFFICIAL = REPO / "tools/tai-e/src/main/resources/commonly-used-taint-config"
OURS = REPO / "baseline/configs/taint"

CATEGORIES = ("cmdi", "sqli", "pathtraver", "xss")

# Official sink files per category (paths relative to OFFICIAL).
OFFICIAL_SINKS = {
    "cmdi": ["sink/injection/java/rce/command.yml"],
    "pathtraver": ["sink/injection/java/path-traversal/path-traversal.yml"],
    "xss": [
        "sink/injection/java/xss/output.yml",
        "sink/injection/java/xss/formatter.yml",
        "sink/injection/javax/xss/output.yml",
        "sink/injection/javax/xss/request-dispatcher.yml",
    ],
    "sqli": [
        "sink/injection/spring-framework/sql-injection/sql-spring.yml",
        "sink/injection/apache-turbine/sql-injection/sql-turbine.yml",
    ],
}


def official_common():
    """Injection sources + transfers. infoleak/ is out of scope and contains a
    malformed entry (index 0 on zero-arg defaultWriteObject()) that crashes Tai-e."""
    files = sorted((OFFICIAL / "source/injection").rglob("*.yml"))
    files += sorted((OFFICIAL / "transfer").rglob("*.yml"))
    return files


def layer_files(layer: pathlib.Path, category: str):
    common = sorted(p for p in layer.glob("*.yml"))
    sink = layer / "sinks" / f"{category}.yml"
    return common + ([sink] if sink.exists() else [])


def assemble(variant: str, category: str, out: pathlib.Path, extras=()):
    assert category in CATEGORIES, category
    files = [OURS / "common/call-site-mode.yml"]
    files += official_common()
    files += [OFFICIAL / f for f in OFFICIAL_SINKS[category]]
    if variant in ("b0b", "b0c"):
        files += layer_files(OURS / "b0b-extra", category)
    if variant == "b0c":
        files += layer_files(OURS / "b0c-extra", category)
    if variant not in ("b0a", "b0b", "b0c"):
        raise SystemExit(f"unknown variant {variant}")
    for extra in extras:
        files += layer_files(pathlib.Path(extra), category)

    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    for i, f in enumerate(files):
        # flat, ordered, collision-free names; keep provenance in the name
        try:
            rel = f.relative_to(REPO)
        except ValueError:
            rel = f
        name = f"{i:03d}_" + str(rel).replace("/", "__")
        shutil.copy(f, out / name)
    (out / "MANIFEST.txt").write_text("\n".join(str(f) for f in files) + "\n")
    return files


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--variant", required=True)
    ap.add_argument("--category", required=True, choices=CATEGORIES)
    ap.add_argument("--out", required=True)
    ap.add_argument("--extra", action="append", default=[])
    a = ap.parse_args()
    files = assemble(a.variant, a.category, pathlib.Path(a.out), a.extra)
    print(f"{a.out}: {len(files)} spec files")


if __name__ == "__main__":
    main()
