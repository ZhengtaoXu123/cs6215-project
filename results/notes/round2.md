# Round 2 (2026-11-28): N5 on real projects, fixing ci-merge FPs, repetitions

## 1. N5 on real projects (neurosym/exec_verify/run_n5_real.py, prompt n5_real.v1)

Design (differences from the OWASP N5):
- The slice runs against the project's own classes and runtime dependencies, so it can call
  public helpers (e.g. Spark's `UriPath.canonical`) instead of copying them. Private or
  instance methods are copied verbatim as static helpers. Object fields get the harness
  configuration (Spark `/public`, `/var/www`), declared as constants; these lines are not
  counted by the faithfulness check.
- Context: for N4 alarms, the triage context (source method, sink method, call-path methods);
  for N1 findings, the flagged method plus up to 6 app-level callers (b0a-ci call graph).
  The package and import lines of every file involved are added, because the model otherwise
  guesses package names.
- Faithfulness: as on OWASP (>= 80% of statements verbatim), after renaming every
  `HttpServletRequest` variable (pReq, httpRequest, ...) to `request` on both sides.
- Oracle: the attacker picks the payload, so every marker variant is tried. Path traversal
  tries `TNT9q/../x` and the backslash form `TNT9q\..\x` of the published CVE-2016-9177 proof
  of concept (seclists fulldisclosure 2016/Nov/13: `GET /..\..\spark\Spark.class`), plus the
  attacker padding. Real-project mock (java/real/SliceRunner.java): the raw URI accessors
  percent-encode `< > " space` etc. as a real container would; the raw query string carries
  name=marker for every parameter name found in the code (string literals and `XxxKey.CONST`
  references, e.g. `ConfigKey.CALLBACK` -> `callback`).

Development fixes (all from the 2 Jolokia alarms, before the main run): request-variable
renaming; percent-encoding of raw URI accessors; parameter names in the query string; a
prompt rule against re-declaring project types (the model wrote stub `JSONAware`,
`ConfigKey`, `IoUtil` classes); imports in the context.

Results (sample 0):

| base | items | verified | unfaithful | compile error | refuted | removed |
|---|---|---|---|---|---|---|
| N1 (3 subjects) | 20 | 6 | 8 | 6 | 0 | 0 |
| N4 (3 subjects) | 45 | 19 | 15 | 11 | 0 | 0 |

N5 removes nothing on real code. Status vs manual label:

| | verified | unfaithful | compile error |
|---|---|---|---|
| N1 | 6 TP / 0 FP | 6 TP / 2 FP | 3 TP / 3 FP |
| N4 | 11 TP / 8 FP | 5 TP / 10 FP | 9 TP / 2 FP |

Findings:
- Every slice in which the marker does NOT reach the sink is unfaithful (9 items). Refuting
  them anyway would remove 5 TPs and 4 FPs (N1: 4 TP / 2 FP, e.g. the true spark
  consumeWithFileResourceHandlers and consumeWithJarResourceHandler findings; N4: 1 TP / 2 FP),
  so the faithfulness gate is doing its job: the real-code slices that would refute are the
  ones the model invented.
- "Verified" is a strong confidence signal for the pure LLM: 6/6 verified N1 findings are
  TP (vs 9/14 for the rest). Keeping only verified findings is a high-precision operating point
  (N1: 6/6 = 1.00) that loses the spark 2.5.1 detection (the verified spark findings are in
  AbstractResourceHandler / JarResourceHandler, not in fixed methods).
- N5 cannot remove the two dominant N4 FP types, by construction:
  (a) cross-handler ci merges: the mock taints every request input, so the jar handler's own
      getPathInfo() reaches its sink; the oracle checks "request data reaches the sink", not
      "this source call site reaches the sink";
  (b) spark 2.7.1 ExternalResource: the traversal check runs after the sink (constructor).
- Execution confirms the CVE mechanics: `UriPath.canonical` removes `/../` (sink values
  `/public/x`), the backslash form survives (`/public/TNT9q\..\x`).
- The Jolokia JVM-agent front end (JDK HttpExchange, not a servlet request) cannot be
  modelled by the servlet mock: those slices are unfaithful (adapted source reads); they keep
  the alarm.
- Cost: +3 to +60 LLM calls per run over the base (one per item plus repairs), +7 s to +4.3 min (corrected 2026-11-29).

## 2. Fixing the cross-handler ci-merge FPs (17 of N4's 20 FPs)

(a) Context sensitivity. N2 specs + Tai-e with 1-obj: alarms spark 150 -> 140, spark27
100 -> 80, jolokia 32 -> 31, but all 28 cross-handler (different_value) alarms of the ci run
remain. Likely cause: the merge goes through the StringBuilder allocated in the static helper
`AbstractResourceHandler.addPaths`; under 1-obj heap contexts are empty, so that one abstract
object is shared by all callers. 2-obj (which adds a heap context) does not scale: on spark
Tai-e ran out of memory at the 8 GB heap limit after 1660 s (exit code 1, no flows;
ci: 6 s, 1-obj: 17 s; the machine has 16 GB). The spark 2.7.1 2-obj run was stopped. The raw
log is kept in results/raw/real/spark/n2v1-qwen3.6-35b-2-obj/; it is not scored.

(b) Triage prompt v2 (prompts/n3_real.v2.md): an explicit same-value check (trace the value
of the source call at the reported line to the sink argument; a shared static helper does not
connect two call chains) plus a `value_chain` / `chain_complete` field.

| | kept | TP | precision | CVEs detected |
|---|---|---|---|---|
| N4 (triage v1) | 45 | 25 | 0.56 | 3/3 |
| N4v2 (triage v2) | 7 | 5 | 0.71 | 2/3 (spark 2.7.1 lost) |

v2 removes 16 of the 17 ci-merge FPs that v1 kept (6 as different_value, 10 as not_a_sink),
but also 21 TPs: 9 because it now treats `UriPath.canonical` as a sanitizer
(sanitized_or_validated), 9 as different_value, 4 as not_a_sink. The `chain_complete` gate is
not the cause (every drop has true_positive = false). The prompt makes the model sceptical
across the board rather than fixing the merge specifically. No further prompt tuning was
done: tuning on the labels of the same 3 CVEs would overfit.

Conclusion for the report: the ci-merge FPs are an analysis artifact that neither 1-obj nor a
stricter prompt removes cleanly; the trade-off is recall (v1, 3/3) vs precision (v2, 0.71).

## 3. Repetitions (scripts/run_reps.sh, scripts/aggregate_reps.py -> results/processed/REPETITIONS.md)

The SoCLaaS endpoint is not deterministic at temperature 0: N1-real on spark27 with sample 1
gave different findings in 4 of 99 files (8 instead of 5 findings). So samples 1 and 2 are
independent reruns of every LLM stage: N2 spec inference (+ Tai-e), N1, N3/N4 triage, N5 on
OWASP; N1-real, N2-real (+ Tai-e), N3/N4-real triage. N5-real was run for sample 0 only.

OWASP (160 cases, micro, mean ± sd over 3 samples):

| method | TPR | FPR | precision | F1 |
|---|---|---|---|---|
| N1 pure LLM | 0.983 ± 0.007 | 0.392 ± 0.019 | 0.715 ± 0.009 | 0.828 ± 0.005 |
| N5 = N1 + exec-verify | 0.975 ± 0.013 | 0.004 ± 0.007 | 0.996 ± 0.007 | 0.985 ± 0.007 |
| N2 LLM specs -> Tai-e | 0.508 ± 0.007 | 0.467 ± 0.014 | 0.521 ± 0.004 | 0.515 ± 0.002 |
| N3 = B0b + triage | 0.312 ± 0.000 | 0.100 ± 0.013 | 0.758 ± 0.023 | 0.443 ± 0.004 |
| N3 = B0c + triage | 0.438 ± 0.013 | 0.171 ± 0.014 | 0.719 ± 0.022 | 0.544 ± 0.016 |
| N4 = N2 + triage | 0.492 ± 0.019 | 0.250 ± 0.033 | 0.663 ± 0.035 | 0.565 ± 0.024 |

Real projects (3 CVEs, 3 samples):

| method | CVEs detected per sample | kept alarms | precision |
|---|---|---|---|
| N1 pure LLM, per file | 2/3, 2/3, 2/3 | 21.3 ± 1.5 | 0.734 ± 0.018 |
| N2 -> Tai-e | 3/3, 3/3, 3/3 | 238 ± 39 | - |
| N3 = B0b + triage | 1/3, 1/3, 1/3 | 9.0 ± 2.0 | 0.531 ± 0.191 |
| N4 = N2 + triage | 3/3, 3/3, 2/3 | 40.0 ± 7.8 | 0.528 ± 0.039 |

- The OWASP ranking and every headline number are stable (sd <= 0.035). N5's FPR stays at
  0-0.0125 (at most one FP per sample) and its F1 at 0.985 ± 0.007; the N5 v2 sample-0 number (0.994) is at the top of
  that range, so the report should quote the mean.
- Real projects: N1 misses spark 2.7.1 in every sample. N4 misses jolokia in sample 2: that
  sample's N2 specs lack the Writer.write XSS sinks, Tai-e finds only 2 alarms (the CVE among
  them), and the triage drops both. Spec-inference variance propagates to detection.
- N3 precision varies most (0.53 ± 0.19) because it keeps only 7-11 alarms.
- Labels: items that appear only in repetitions, N5 or triage v2 are labelled by the same
  rules plus 8 new ones (scripts/prelabel_real.py, 64 new keys). The author verified all 129
  labels on 2026-11-28.

## 4. N5-real repetitions (2026-11-29, scripts/run_n5_real_reps.sh)

N5-real on samples 1 and 2 (bases: N1-real and N4-real of the same sample). 4 LLM read timeouts
in spark N1 r1 were rerun. scripts/hybrid_real.py now aggregates samples 0-2
(results/processed/real/HYBRID.md):
- N5 removes no alarm in any sample. Verified N1 findings: 15/15 TP (vs 32/49 for the rest).
- Every marker-missed slice is unfaithful (29 items: 19 TP, 10 FP).
- H = N1 + verified N4: 3/3 CVEs in every sample, precision 0.70 ± 0.04 (N4 0.53 ± 0.04,
  union 0.60 ± 0.01); variant-as-FP 0.64 ± 0.09 (union 0.57 ± 0.02). In sample 2 N4 misses
  Jolokia but N1 finds it.

## 5. Full OWASP Benchmark, sample 0 (2026-11-29, scripts/run_full.sh)

All LLM methods on the 1,478 cases; no LLM errors. Micro TPR / FPR / F1:
N1 0.985 / 0.388 / 0.843; N5 0.981 / 0.004 / 0.988 (3 FP, 3 TP lost); N3-B0b 0.315 / 0.110 / 0.446;
N3-B0c 0.462 / 0.173 / 0.571; N4 0.422 / 0.157 / 0.540.
Held-out (the 1,318 cases outside s40, never used for development): N5 0.980 / 0.005 / 0.988,
N1 0.984 / 0.388 / 0.845. The s40 result is not a tuning artifact.

## 6. Full OWASP Benchmark, samples 1 and 2 (2026-11-29, scripts/run_full.sh 1|2)

No LLM errors. scripts/aggregate_full.py -> results/processed/FULL.md (mean ± sd over 3 samples):
N1 F1 0.843 ± 0.004 (FPR 0.389); N5 F1 0.988 ± 0.001, FPR 0.004 ± 0.001 (FP 3, 2, 4; TP lost
3, 6, 4); held-out (1,318 cases) N5 F1 0.988 ± 0.002. All sd <= 0.012. The report now uses the
full benchmark as the main OWASP result; s40 remains the development subset.

## 7. Labels for B0b/B0c and N2 (round 3, 2026-11-29)

The 219 alarms of B0b/B0c and N2 (3 samples) that no LLM method kept are now labelled:
74 by the rules verified on 2026-11-28, 145 by 26 new rules (scripts/prelabel_real.py, block
`round 3`), all checked by the author on 2026-11-29 (results/labels/real/REVIEW_round3.md).
348 labels in total. Precision: B0b = B0c 0.25 (59 alarms); N2 0.31 ± 0.06; triage raises it to
0.53 (N3 on B0b, N4 on N2).
