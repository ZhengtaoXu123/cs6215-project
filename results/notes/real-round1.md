# Real projects, round 1 (CWE-Bench-Java, qwen3.6:35b, r0, 2026-11-15)

Subjects (buggy versions, shallow-fetched to subjects/real/, built by scripts/build_real.py):
- spark 2.5.1, CVE-2016-9177, path traversal (CWE-22), 12k LOC. Entry: MatcherFilter / SparkFilter.
- jolokia 1.4.0, CVE-2018-1000129, XSS (CWE-79), agent/core + agent/jvm, 34k LOC.
  Entry: AgentServlet (servlet) + JolokiaHttpHandler (JDK HTTP server).
CWE-Bench-Java has no CWE-89, so the real projects cover pathtraver/xss (cmdi candidates
are Jenkins plugins / libraries without an HTTP entry point).

Candidates rejected: xxl-job 2.2.0 (stored XSS through the DB: no source->sink flow inside
the app), undertow 1.0.16 (Windows-only backslash traversal through Undertow's own exchange API).

Setup
- No JDK 8 on this machine: javac -source/-target 8 with Tai-e's JDK 8 rt.jar as bootclasspath
  (spark uses sun.reflect.ConstantPool).
- Hand-written deployment harnesses (subjects/real/harness/*), at most 20 lines each, mirroring
  how the framework wires its HTTP entry objects. Analysis classpath = app classes + API jars only.
- Alarm = distinct (source call site, sink call site), with both endpoints in app code.
  JDK-internal endpoints (sun.misc readLine, FilePermission, ...) are dropped.
- CVE hit: a method changed by the fix lies on the alarm's path. Tai-e reports only endpoints
  and its TFG is pruned, so the path is approximated on the app-level call graph (methods
  related to the source method that can reach the sink method). This over-approximates;
  e.g. spark GzipUtils.checkAndWrap header -> File alarms count as CVE-path.

Results: results/processed/real/COMPARISON.md

| subject | method | alarms | CVE-path alarms | detected |
|---|---|---|---|---|
| spark | B0a | 0 | 0 | no |
| spark | B0b / B0c | 27 | 15 | yes |
| spark | N2 -> Tai-e | 150 | 81 | yes |
| spark | N3 (B0b + triage) | 5 | 4 | yes |
| spark | N4 (N2 + triage) | 38 | 13 | yes |
| jolokia | B0a / B0b / B0c | 0 | 0 | no |
| jolokia | N2 -> Tai-e | 32 | 12 | yes |
| jolokia | N4 (N2 + triage) | 2 | 2 | yes |

Observations
- Jolokia: every hand/official spec misses the CVE. The JSONP callback reaches
  `Writer.write(String)` (IoUtil.streamResponseAndClose) and `OutputStream.write(byte[])`;
  none are XSS sinks in the official/B0b configs. N2 labels `Writer.write` as an XSS sink,
  so the CVE is found. This is the spec-gap argument for N2 on real code.
- N2 specs are noisy: `URI.toString` / `URL.toExternalForm` labelled as XSS sinks, and
  `getRemoteAddr` / `getInitParameter` as sources. Alarms go up 5x (spark 27->150).
- Triage keeps the CVE in all three runs and removes 81-94% of alarms. Kept non-CVE alarm
  (spark N3): FilterTools.getRelativePath(getRequestURI) -> ExternalResource. This is the same
  traversal through the servlet-filter deployment, not counted by the call-graph criterion.
- "CVE-path alarms dropped" (e.g. 11/15 on spark B0b) are mostly over-approximated
  CVE-path alarms (header/method-name sources merged by ci); the alarms kept are the real
  getPathInfo -> File/URL flows. Manual labelling of a sample is still needed for precision.
- Cost: triage costs 27-150 calls, 51k-419k prompt tokens, 1-2.5 min per subject.

TODO: pure-LLM baseline on real code (per-file N1), N5 on real alarms, a 3rd CVE
(spark 2.7.1 CVE-2018-9159 reuses the harness), manual labels for kept alarms, N2 token cost
in the table (in results/raw/specs/n2-<subject>-*/summary.json).

## Round 1b: third CVE + pure-LLM baseline (same day)

Added spark 2.7.1, CVE-2018-9159 (path traversal through classpath resources:
ClassPathResource -> ClassLoader.getResource / getResourceAsStream). It reuses the 2.5.1 harness.
N1-real (neurosym/pure_llm/run_n1_real.py, prompt n1_real.v1) sends every main source file on
its own (comments stripped) and asks for vulnerable methods. A finding is a CVE hit if its
method is a fixed method.

| method | spark 2.5.1 | spark 2.7.1 | jolokia 1.4.0 | CVEs detected |
|---|---|---|---|---|
| B0b (a-priori specs) | yes, 27 alarms | no, 32 alarms | no, 0 alarms | 1/3 |
| N1 pure LLM, per file | yes, 9 findings | no, 5 findings | yes, 6 findings | 2/3 |
| N2 -> Tai-e | yes, 150 | yes, 100 | yes, 32 | 3/3 |
| N3 = B0b + triage | yes, 5 | no, 2 | no, 0 | 1/3 |
| N4 = N2 + triage | yes, 38 | yes, 5 | yes, 2 | 3/3 |

- spark 2.7.1 is a second spec-gap case. B0b has no classpath-resource sinks. N2 labels
  ClassLoader/Class.getResource(AsStream) as path-traversal sinks, and only the N2-based methods detect it.
- The pure LLM per file does well when source and sink are close (jolokia: the callback is
  concatenated into the response in the same file, and it finds both front ends). It misses
  the cross-file classpath flow in spark 2.7.1: the request path is read in AbstractResourceHandler,
  while the sink is reached through ClassPathResource in another file. It flags the 2.5.1/2.7.1
  shared code (ExternalResource, ResourceUtils.getFile) in both versions, so its spark 2.7.1
  findings are about the wrong (already fixed) code path.
- Memorization caveat as for OWASP: these CVEs are public (2016-2018); the per-file pure LLM
  may recall them. N4 relies less on recall: Tai-e has to find a flow first.
- Cost: N1-real reads all files, 91-165 calls and 107k-251k prompt tokens per subject. This is
  similar to triage of N2 alarms (32-150 calls).
- Precision is still unmeasured for every method (only CVE-path alarms are labelled).
  Next: manually label the kept alarms / findings (small: 2-38 per run).

## Manual labels of kept alarms / findings (claude pre-labels, NOT yet verified by the author)

scripts/prelabel_real.py -> results/labels/real/labels.json (65 distinct items, rules + evidence
in the script docstring). The precision column is in results/processed/real/COMPARISON.md.
Only alarms kept by LLM-based methods are labelled; raw Tai-e runs (27-150 alarms) are not.

| method | kept alarms (3 CVEs) | TP | precision | CVEs detected | low-certainty labels |
|---|---|---|---|---|---|
| N1 pure LLM per file | 20 | 13 | 0.65 | 2/3 | 6 |
| N3 = B0b + triage | 7 | 5 | 0.71 | 1/3 | 0 |
| N4 = N2 + triage | 45 | 25 | 0.56 | 3/3 | 3 |

Per subject (N4): spark 20/38, spark27 3/5, jolokia 2/2. N1: 7/9, 1/5, 5/6.

- N4 false positives are dominated by one pattern: 17 of 20 are context-insensitive
  cross-handler merges in spark 2.5.1. The path read by JarResourceHandler is reported at a
  ClassPathResource sink, and vice versa; both handlers read the same request API, so the
  code shown to the triage looks plausible and it keeps them. A 1-obj run or a "same value?"
  check in the triage prompt is the obvious fix (not done).
- The remaining N4/N3 FPs (4) are spark 2.7.1 flows into ExternalResource that the newly
  added DirectoryTraversal.protectAgainstForExternal check sanitizes. The check runs after
  resource construction, so the triage missed it.
- N1's FPs are speculative "if this parameter were attacker-controlled" findings in utility
  code (ResourceUtils.getFile variants), and a flow already fixed in 2.7.1.
- Threat: the labels were written by the same model family that is evaluated (Claude, not
  qwen, but still an LLM). They must be checked by the author before the report.
  The "low" certainty labels are the jar-handler variant and the ResourceUtils.getFile(URL) reachability.
