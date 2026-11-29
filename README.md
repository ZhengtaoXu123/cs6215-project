# cs6215-neurosym-taint

Artifact of the CS6215 (Fall 2026, NUS) individual project **"Symbolic vs. Neuro-Symbolic Taint
Analysis for Java Injection Vulnerabilities"** (CWE-78 command injection, CWE-89 SQL injection,
CWE-22 path traversal, CWE-79 cross-site scripting).

- **Symbolic baseline:** [Tai-e](https://github.com/pascal-lab/Tai-e) 0.5.5 (pointer-analysis-based
  taint analysis, context-insensitive, call-site mode) with three specification sets B0a/B0b/B0c.
- **Neuro-symbolic analyzers (my design):** N1 pure LLM, N2 LLM-inferred specifications validated
  symbolically and handed to Tai-e, N3 LLM triage of Tai-e alarms, N4 = N2 + triage, and the main
  design **N5: execution-checked slices** (the LLM copies a verbatim slice of the claimed flow, which is
  checked for faithfulness, compiled and run on an attacker request). Plus an extension, the tiered
  hybrid H = N1 ∪ (N4 alarms verified by N5).
- **Subjects:** [OWASP Benchmark](https://github.com/OWASP-Benchmark/BenchmarkJava) v1.2 (1,478 cases in the four CWEs) and three CVEs from
  [CWE-Bench-Java](https://github.com/iris-sast/cwe-bench-java): Spark 2.5.1 (CVE-2016-9177),
  Spark 2.7.1 (CVE-2018-9159), Jolokia 1.4.0 (CVE-2018-1000129).
- **Model:** `qwen3.6:35b` via NUS SoCLaaS (OpenAI-compatible API), temperature 0, three samples
  (repetitions) per LLM stage.

**Every LLM response is committed** (`results/raw/llm_cache/`), so all reported numbers can be
reproduced **without an API key or network access** (see "Reproduce without a key").

## Repository layout

```
README.md, AGENTS.md          # this file; instructions for coding agents (Claude Code, Codex)
env.sh                        # source first: JAVA_HOME (JDK 17), TAIE_JAR, REPO_ROOT
.env.example                  # LLM endpoint template; copy to .env (git-ignored, never commit)
tools/tai-e/                  # git submodule: Tai-e (built to tools/tai-e/build/tai-e-all-0.5.5-SNAPSHOT.jar)
subjects/BenchmarkJava/       # git submodule: OWASP Benchmark v1.2 (ground truth: expectedresults-1.2.csv)
subjects/real/harness/        # hand-written Tai-e entry harnesses for Spark and Jolokia (<= 20 lines each)
subjects/real/<slug>/         # buggy versions of the CVE projects (git-ignored; scripts/fetch_real.sh)
baseline/configs/taint/       # Tai-e taint specs: base (B0a), b0b-extra, b0c-extra, common (call-site mode)
prompts/                      # versioned prompts: n1_detect.v1, n1_real.v1, n2_spec.v1, n3_triage.v1,
                              #   n3_real.v1, n3_real.v2 (abandoned), n5_slice.v1, n5_real.v1
neurosym/
  llm_client.py               # OpenAI-compatible client with on-disk response cache (key = request + sample)
  context.py                  # code shown to the model (comments stripped, label-leaking names rewritten)
  pure_llm/run_n1*.py         # N1 on OWASP / on real projects
  spec_infer/run_n2.py        # N2: API extraction from bytecode, LLM labelling, symbolic validation -> YAML
  triage/run_n3*.py           # N3/N4 triage on OWASP / on real projects
  exec_verify/run_n5*.py      # N5 on OWASP / on real projects; java/ = slice runners and mock request
scripts/
  setup.sh                    # one-shot setup: submodules, JRE 1.8 for Tai-e, Tai-e jar, OWASP build
  fetch_real.sh, build_real.py, real_subjects.py   # real subjects: fetch pinned commits, build, config
  run_owasp.py, run_real.py, run_taie.sh           # run Tai-e (any spec set / context sensitivity)
  gen_owasp_harness.py, taint_config.py, parse_flows.py
  score_owasp.py, score_real.py                    # scoring (OWASP ground truth; CVE detection + labels)
  run_reps.sh, run_full.sh, run_n5_real_reps.sh    # the LLM experiment batches (samples 0-2)
  aggregate_full.py, aggregate_reps.py, hybrid_real.py, aggregate_cost.py, compare_real.py, compare_runs.py  # tables
  prelabel_real.py            # labelling rules for real-project alarms (all 348 labels author-verified)
results/
  raw/owasp/<run>/, raw/real/<subject>/<run>/       # per-run outputs (predictions, flows, meta, N5 results)
  raw/specs/n2-<subject>-<model>-r<k>/             # N2 raw/valid specs + validator summary
  raw/llm_cache/qwen3.6_35b/                       # every LLM request/response
  processed/owasp/<run>/, processed/real/<subject>/<run>/   # metrics.csv, predictions.csv, alarms.json
  processed/FULL.md, REPETITIONS.md, real/HYBRID.md, COST.md      # aggregated tables (see below)
  labels/real/labels.json, REVIEW_round3.md        # manual labels of real-project alarms
  notes/                       # lab notes per round (design iterations, negative results)
  logs/                        # logs of the batch runs
```

Run ids: `b0a-ci`, `b0b-ci`, `b0c-ci`, `b0c-1-obj` (Tai-e); `n1-qwen3.6-35b-full-r<k>`,
`n2v1-qwen3.6-35b-ci[-r<k>]`, `n3-<base>-qwen3.6-35b-full-r<k>` (N3/N4), `n5-n1-qwen3.6-35b-full-r<k>-r<k>`
on OWASP; `...-s40-...` are the 160-case development-subset runs; real-project runs use the same
names without `full`/`s40`.

## Environment

Tested on macOS (Apple Silicon, 16 GB RAM). Needs:

- JDK 17 (Tai-e and the N5 slice runner; `env.sh` defaults to Homebrew's `openjdk@17`, override with
  `JAVA_HOME_17=/path/to/jdk17`), Maven 3, Git, Python >= 3.9 (standard library only, no pip packages).
- About 3 GB of disk (Tai-e build, OWASP Benchmark, real subjects, results).
- For new LLM calls only: an OpenAI-compatible endpoint. The study used NUS SoCLaaS (NUS network/VPN).

```bash
source env.sh
scripts/setup.sh          # submodules, JRE 1.8 (sparse, ~71 MB), Tai-e fat jar, OWASP build + API jar
scripts/fetch_real.sh     # Spark 2.5.1, Spark 2.7.1, Jolokia 1.4.0 at pinned commits; CWE-Bench-Java; build
```

## Reproduce the reported tables (minutes, from committed results)

The aggregation scripts read the committed per-run results and print the tables of the report:

| Report | Command | Output |
|---|---|---|
| Table 1 (OWASP, 1,478 cases, 3 samples, incl. held-out 1,318 cases) | `python3 scripts/aggregate_full.py` | `results/processed/FULL.md` |
| Table 2 (real CVEs, 3 samples; fix hit and fix hit with a TP alarm) and s40 repetitions | `python3 scripts/aggregate_reps.py` | `results/processed/REPETITIONS.md` |
| Tables 3 and 5 (N5 on real projects, tiered hybrid) | `python3 scripts/hybrid_real.py` | `results/processed/real/HYBRID.md` |
| Table 4 (cost per run, sample 0; definitions in the script's docstring) | `python3 scripts/aggregate_cost.py` | `results/processed/COST.md` |
| Real-project details per run | `python3 scripts/compare_real.py` | `results/processed/real/COMPARISON.md` |

## Reproduce without a key (re-run the pipelines from the LLM cache)

Every LLM response is cached under the full request plus a sample index. Pointing the client at an
unreachable endpoint makes it answer every request from the cache (a cache miss would fail loudly):

```bash
source env.sh
export LLM_BASE_URL=http://cache-only.invalid LLM_API_KEY= LLM_MODEL=qwen3.6:35b
python3 -m neurosym.spec_infer.run_n2 --subject owasp --sample 0     # 9/9 cache hits, 123 valid specs
```

Note that re-running a pipeline rewrites its result files (and the cost fields in them: a cached run
takes seconds). `git diff --stat results/` shows what changed; `git checkout -- results/` restores the
committed version.

### Baseline (Tai-e, no LLM)

```bash
for v in b0a b0b b0c; do scripts/run_owasp.py --variant $v --cs ci && scripts/score_owasp.py $v-ci; done
scripts/run_owasp.py --variant b0c --cs 1-obj && scripts/score_owasp.py b0c-1-obj
for s in spark spark27 jolokia; do for v in b0a b0b b0c; do
  scripts/run_real.py $s --variant $v && scripts/score_real.py $s $v-ci; done; done
```

`--cs 2-obj` is the negative result (out of memory at 6-8 GB; `results/notes/b0c-2-obj.md`).

### Neuro-symbolic analyzers

```bash
scripts/run_full.sh 0; scripts/run_full.sh 1; scripts/run_full.sh 2   # OWASP: N1, N3 (B0b, B0c), N4, N5 on all cases
scripts/run_reps.sh 0;  scripts/run_reps.sh 1;  scripts/run_reps.sh 2  # s40 subset + real projects: N1, N2 (+Tai-e), N3, N4
python3 -m neurosym.exec_verify.run_n5_real spark --base n1-qwen3.6-35b-r0      # N5 on real projects, sample 0
python3 -m neurosym.exec_verify.run_n5_real spark --base n3-n2v1-qwen3.6-35b-ci-qwen3.6-35b-r0
scripts/run_n5_real_reps.sh                                            # N5 on real projects, samples 1-2
python3 -m neurosym.triage.run_n3_real spark --base n2v1-qwen3.6-35b-ci --prompt n3_real.v2   # triage v2 (abandoned)
```

`run_reps.sh` runs N2 spec inference for sample k and Tai-e with the inferred specs
(`scripts/run_real.py <subject> --variant b0a --extra build/specs/n2-<subject>-qwen3.6-35b-r<k>`).
With a real endpoint in `.env` instead of the cache-only settings, the same commands make new LLM calls
(new sample indices give new cache entries).

## Method summary

| ID | Module | Prompt | What it does |
|----|--------|--------|--------------|
| B0a/b/c | `scripts/run_owasp.py`, `run_real.py` | - | Tai-e, bundled / hand-written / OWASP-tuned specs |
| N1 | `neurosym/pure_llm/run_n1.py`, `run_n1_real.py` | `n1_detect.v1`, `n1_real.v1` | LLM reads one servlet / one source file, reports vulnerable flows |
| N2 | `neurosym/spec_infer/run_n2.py` | `n2_spec.v1` | bytecode -> called library APIs -> LLM labels source/sink/transfer -> validator -> YAML layer for Tai-e |
| N3/N4 | `neurosym/triage/run_n3.py`, `run_n3_real.py` | `n3_triage.v1`, `n3_real.v1` | LLM reviews each Tai-e alarm with its context; can only remove alarms |
| N5 | `neurosym/exec_verify/run_n5.py`, `run_n5_real.py` | `n5_slice.v1`, `n5_real.v1` | LLM writes a verbatim slice; >= 80% of lines must match the code; compiled and run with a mock request whose untrusted accessors return a marker payload; alarm dropped only if a faithful slice runs and the marker does not reach the sink |
| H | `scripts/hybrid_real.py` | - | N1 findings ∪ N4 alarms whose N5 slice is verified (post-hoc extension) |

Leakage control: comments are stripped and file names or URLs that encode the category or expected
verdict are rewritten (`neurosym/context.py`); no ground truth is shown to the model; N2 sees only API
signatures.

## Evaluation protocol

- **OWASP:** micro TPR, FPR, precision, F1 against `expectedresults-1.2.csv`. A Tai-e flow is attributed to
  a test case only if both its source and sink are in that test case's class (`score_owasp.py --rule`).
  The 160-case subset `s40` (40 per category, half vulnerable, fixed seed) was the development set; the
  other 1,318 cases are a held-out test (`aggregate_full.py` reports both).
- **Real projects:** a CVE is detected if an alarm's path contains a method changed by the official fix;
  precision from manual labels (`results/labels/real/labels.json`, rules in `scripts/prelabel_real.py`,
  every label checked by the author against the code and fix diffs).
- **Repetitions:** the SoCLaaS endpoint is not deterministic at temperature 0, so every LLM stage was run
  with samples 0, 1, 2 (separate cache entries).

## Notes and negative results

`results/notes/` documents every round: B0 diagnosis, the s40 development runs, the real-project round,
N5 oracle v1 -> v2, triage v2 (abandoned), 1-obj (ineffective) and 2-obj (out of memory), repetitions,
the full-benchmark runs and the labelling rounds. Key setup findings:

- Tai-e's bundled specs define servlet sources only on the wrapper classes, have an out-of-range index
  that crashes the loader, and mark `PrintWriter.write(String,int,int)` with the length as the sink.
- Tai-e treats every non-JRE jar as application code: with all 126 OWASP dependency jars the analysis of
  8 servlets did not finish in 16 min; with only the Java EE API jar it takes 13 s. All methods therefore
  analyse application classes plus API jars only.
- Untyped transfers create taint objects of the declared type (`Object`) that the pointer analysis drops
  at the next `(String)` cast; N2's validator types them as `String`.

## Resource budget

SoCLaaS has no token quota; the constraints were wall-clock time and a 16 GB laptop (8 GB Tai-e heap).
Costs per run are in Table 4 of the report (e.g. N1 on all OWASP cases: 1,481 calls, 11 min; N5: 16 min
more).
