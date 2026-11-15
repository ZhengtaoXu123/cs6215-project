# cs6215-neurosym-taint

CS6215 (Fall 2026) individual project: **symbolic vs. neuro-symbolic taint analysis for Java injection
vulnerabilities** (CWE-78 command injection, CWE-89 SQL injection, CWE-22 path traversal, CWE-79 XSS).

- **Symbolic baseline**: [Tai-e](https://github.com/pascal-lab/Tai-e) pointer-analysis-based taint analysis.
- **Neuro-symbolic analyzers**: LLM components layered around Tai-e (spec inference, flow triage),
  plus a pure-LLM reference. *Work in progress.*

> Status: environment + baseline smoke test. See `PLAN.md` in the parent project folder for the study design.

## Layout

```
env.sh                       # source first: sets JAVA_HOME (JDK 17), TAIE_JAR, REPO_ROOT
tools/tai-e/                 # submodule: Tai-e (built to build/tai-e-all-*.jar)
subjects/BenchmarkJava/      # submodule: OWASP Benchmark v1.2 (ground truth: expectedresults-1.2.csv)
baseline/configs/taint/
  common/call-site-mode.yml  # shared by every Tai-e run
  b0b-extra/common.yml       # B0b: hand-written sources + transfers
  b0b-extra/sinks/<cat>.yml  # B0b: hand-written sinks per category
scripts/
  setup.sh                   # one-shot environment setup
  gen_owasp_harness.py       # Tai-e entry harness (main) for selected test cases
  taint_config.py            # assemble a taint-config dir for (variant, category)
  parse_flows.py             # parse Tai-e TaintFlow lines
  run_owasp.py               # run a variant on OWASP, one Tai-e run per category
  score_owasp.py             # score a run against expectedresults-1.2.csv
  run_taie.sh                # generic Tai-e runner (ad-hoc use)
neurosym/ prompts/           # (todo) LLM components and versioned prompts
results/raw/owasp/<run_id>/<category>/     # stdout.log.gz, flows.json, meta.json, TFG
results/processed/owasp/<run_id>/          # predictions.csv, metrics.csv, metrics.md
build/                       # generated, git-ignored
```

## Setup

Requirements: JDK 17, Maven, Git, Python ≥ 3.9 (macOS: `brew install openjdk@17 maven graphviz`).

```bash
source env.sh
scripts/setup.sh
```

`setup.sh` fetches only `JREs/jre1.8` from Tai-e's `java-benchmarks` submodule via sparse checkout
(~71 MB). The full submodule is several GB.

## Baseline configurations

| ID  | Taint specs |
|-----|-------------|
| B0a | Tai-e's bundled `commonly-used-taint-config`, injection part + string transfers (infoleak dropped) |
| B0b | B0a + `baseline/configs/taint/b0b-extra/` (hand-written servlet sources, JDBC + `PrintWriter.format` sinks, decode/collection transfers). Frozen before the first full run |
| B0c | B0b + `baseline/configs/taint/b0c-extra/` (fixes from the FN diagnosis of B0b on OWASP: typed container transfers, `result[*]` source, corrected `PrintWriter.write` sinks). **Tuned on the benchmark**, so optimistic |

Both add `call-site-mode: true`. The OWASP harness calls each servlet's `doPost(null, null)`, so specs must
match at call sites rather than on resolved call edges.

Notes on the official spec set, found during setup:
- It defines servlet sources only on `ServletRequestWrapper` / `HttpServletRequestWrapper`, not on the
  `ServletRequest` / `HttpServletRequest` interfaces, and has no `java.sql.Statement` sinks.
- `sink/infoleak/java-io/java-io.yml` has `index: 0` on the zero-arg `defaultWriteObject()`, which makes
  Tai-e throw `ArrayIndexOutOfBoundsException` when loading the config.
- `sink/injection/java/xss/output.yml` marks `PrintWriter.write(String,int,int)` and `write(char[],int,int)`
  with `index: 2` (the length) instead of `0` (the data).
- Transfers without `type` create taint objects of the declared return type (e.g. `Object` for
  `Enumeration.nextElement`), and the pointer analysis drops them at the next `(String)` cast. B0b had
  this bug, which B0c fixes. Container-returning sources (`getParameterValues`, `getParameterMap`,
  `getParameterNames`, `getHeaders`) had 0% recall in B0b.

Notes on scaling, found during the smoke test:
- Tai-e treats **every non-JRE jar as application code** (`Project.isApp`). With all 126 Benchmark
  dependency jars (Spring, HSQLDB, ESAPI, ...) on the classpath, `cs:ci` pointer analysis did not finish
  in 16 min on 8 servlets. With only `javaee-api-8.0.1.jar` (servlet API signatures for call-site
  matching), the run takes 13 s and reaches about 9k methods. The cost is that sinks declared on dropped
  libraries (e.g. Spring `JdbcTemplate`) cannot be resolved. `only-app:true` with the reduced classpath
  reached only 119 methods and found 0 flows, so it is not used.
- Under `cs:ci`, taint from one servlet leaks into sinks of other servlets through shared JDK/helper
  code. Flows are therefore attributed to a test case only when **both source and sink are in that
  test case's class**.

## Running and scoring on OWASP Benchmark

Categories: `cmdi` (CWE-78, 251 cases), `sqli` (CWE-89, 504), `pathtraver` (CWE-22, 268), `xss` (CWE-79, 455).
Each category gets its own harness (only that category's servlets) and its own sink set, so every
reported flow belongs to that category.

```bash
scripts/run_owasp.py --variant b0b --cs ci          # -> results/raw/owasp/b0b-ci/
scripts/score_owasp.py b0b-ci                       # -> results/processed/owasp/b0b-ci/
scripts/score_owasp.py b0b-ci --rule sink-class     # attribution ablation
```

Scoring rule: a test case counts as flagged when at least one flow has **both source and sink inside that
test case's class** (`same-class`). `sink-class` drops the source condition, which shows how many flags
come from cross-test-case merging. Metrics: TPR, FPR, OWASP score (TPR − FPR), precision, F1, per
category plus micro and macro (per-category average, as on the official scorecard).

Quick smoke test (8 cases, about 20 s):

```bash
scripts/run_owasp.py --variant b0b --cs ci --tag smoke \
  --tests BenchmarkTest00006,BenchmarkTest00051,BenchmarkTest00008,BenchmarkTest00052,BenchmarkTest00001,BenchmarkTest00063,BenchmarkTest00013,BenchmarkTest00147
scripts/score_owasp.py b0b-ci-smoke
```

## Neuro-symbolic analyzers (LLM)

LLM access: copy `.env.example` to `.env` (git-ignored) and fill in an OpenAI-compatible endpoint
(SoCLaaS: NUS network/VPN), key and model id. `LLM_BASE_URL=dryrun` runs every pipeline offline with a stub.
Every LLM response is cached in `results/raw/llm_cache/<model>/`, keyed by the full request plus a
repetition index. Re-running reproduces the reported numbers without a key.

| ID | Module | What it does |
|----|--------|--------------|
| N1 | `neurosym/pure_llm/run_n1.py` | Pure LLM: servlet + referenced helpers + CWE description → vulnerable? (`prompts/n1_detect.v1.md`) |
| N2 | `neurosym/spec_infer/run_n2.py` | LLM labels library APIs (from bytecode, resolved to declaring class) as source/sink/transfer → symbolic validation → Tai-e spec layer (`prompts/n2_spec.v1.md`) |
| N3 | `neurosym/triage/run_n3.py` | LLM reviews each test case Tai-e flags, given the reported flows mapped to code lines. Can only remove alarms (`prompts/n3_triage.v1.md`) |
| N4 | N2 + N3 | `run_n3 --base <N2 Tai-e run>` |

Leakage control (`neurosym/context.py`): comments are stripped and category-bearing URLs are rewritten.
No ground truth is ever shown to the model. N2 sees only API signatures.

```bash
# LLM subset: label-stratified, fixed seed, the same cases for every method (per-category N)
python3 -m neurosym.pure_llm.run_n1 --per-category 40
python3 -m neurosym.triage.run_n3 --base b0c-ci --per-category 40
python3 -m neurosym.spec_infer.run_n2 --subject owasp
scripts/run_owasp.py --variant b0a --extra build/specs/n2-owasp-<model>-r0 --run-id n2-<model>-r0-ci
python3 -m neurosym.triage.run_n3 --base n2-<model>-r0-ci --per-category 40      # N4
scripts/score_owasp.py <run_id>; scripts/compare_runs.py
```
Repetitions: add `--sample 1`, `--sample 2` (distinct cache entries).

Negative result: `cs:2-obj` ran out of memory (6 GB heap) after 24 min on the smallest category. See
`results/notes/b0c-2-obj.md`.
