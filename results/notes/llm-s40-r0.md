# First real-model runs (qwen3.6:35b, sample r0, 2026-11-15)

Subset: s40 = 40 cases/category (20 true / 20 false, seed 6215), 160 cases.
Tai-e runs re-scored on the same subset: `scripts/score_owasp.py <run> --per-category 40` -> `<run>@s40`.
Table: results/processed/owasp/COMPARISON-s40.md.

| method | TPR | FPR | prec | F1 | macro score | LLM tokens (in+out) |
|---|---|---|---|---|---|---|
| B0b (Tai-e, a-priori specs) | 0.312 | 0.263 | 0.543 | 0.397 | 0.050 | - |
| B0c (Tai-e, tuned specs) | 0.450 | 0.388 | 0.537 | 0.490 | 0.062 | - |
| N1 pure LLM | 0.988 | 0.388 | 0.718 | 0.832 | 0.600 | 280k+28k (160 calls) |
| N2 (official + LLM specs v1) -> Tai-e | 0.500 | 0.450 | 0.526 | 0.513 | 0.050 | 12k+7k (9 calls) |
| N3 = B0b + LLM triage | 0.312 | 0.087 | 0.781 | 0.446 | 0.225 | 93k+8k (47 calls) |
| N3 = B0c + LLM triage | 0.438 | 0.163 | 0.729 | 0.547 | 0.275 | 132k+12k (69 calls) |
| N4 = N2 + LLM triage | 0.487 | 0.225 | 0.684 | 0.569 | 0.263 | 155k+15k (78 calls) |

N2 on all 1478 cases: TPR 0.439 / FPR 0.437 (B0c: 0.476 / 0.448), with no hand-written specs.

Observations
- Triage cuts FPR by ~60-65% (B0b 0.263->0.087, B0c 0.388->0.163) and loses
  one TP of 35 on B0c (cmdi).
- N2 v1 spec quality: 145 raw / 123 valid specs (18 bad transfer index, 4 bad source index).
  Errors: File/FileInputStream/FileOutputStream constructors labelled as transfers,
  not path-traversal sinks (only Paths.get is a sink); PrintWriter.print/write/println
  never labelled (XSS sinks are System.out PrintStream.println, which is wrong);
  Runtime.getRuntime and HttpSession.getAttribute labelled as sources.
  The official config supplies the missing File sinks, so the N2 layer is additive here.
- N1 TPR 0.99 is suspicious: OWASP Benchmark is public (2015-) and likely in training
  data. Threat to validity; needs a memorization check (renamed classes/params,
  or results on the CWE-Bench-Java projects).

## N5: LLM detection + execution-checked slice witness (neurosym/exec_verify/run_n5.py)

N1 error analysis (31 FPs): the LLM traces the flow correctly but gets concrete
semantics wrong: about 8 constant-condition errors (e.g. "294 - 86 is not > 200"),
about 13 list-index errors (add safe/param/moresafe; remove(0); get(1) is "moresafe"),
and about 5 string-rewrite/switch errors. Intersecting N1 with Tai-e does not help
(N1 and B0c together: TP 36 / FP 12).

N5: for each N1 alarm, the LLM extracts a verbatim slice `Slice.run(request)` returning
the sink argument(s). The faithfulness check requires that at least 80% of statements occur
verbatim in the shown code. The slice is then executed with a mock request whose untrusted
inputs carry a CWE marker (cmdi `TNT9q;id`, sqli `TNT9q' OR 1=1`, pathtraver `TNT9q/../x`,
xss `TNT9q<b>`). The alarm is kept if the marker reaches the sink value; otherwise it is dropped.
When a slice fails to compile, throws, or is unfaithful, the N1 verdict is kept.

| variant | TPR | FPR | prec | F1 | macro score |
|---|---|---|---|---|---|
| N1 | 0.988 | 0.388 | 0.718 | 0.832 | 0.600 |
| N5, oracle v1 (input = marker) | 0.963 | 0.000 | 1.000 | 0.981 | 0.963 |
| N5, oracle v2 (marker + attacker padding) | 0.988 | 0.000 | 1.000 | 0.994 | 0.988 |

- 110 slices: all compile (3 after one repair turn) and all execute. Mean faithfulness is
  0.97 (min 0.82). Every refutation shows the concrete reason in the sink value:
  "moresafe", "This_should_always_happen", "barbarians_at_the_gate", or ESAPI-encoded output.
- Oracle v2 was added AFTER seeing the two v1 false negatives. Both are XSS cases whose code
  trims the last character (`substring(0, len-1)`, `replace(len-1, len, "Z")`), so the full
  marker no longer appears, although the payload does. Padding models an attacker who
  appends filler. Report v1 as the a-priori number and v2 as the refined one.
- Infrastructure fixes, not tuning:
  - added empty Servlet LocalStrings bundles (the API-only javaee jar lacks them, so
    Cookie's static init threw);
  - rendering `java.nio.file.Path` (it is Iterable<Path>, which caused infinite recursion).
- Cost: 2 LLM calls per checked case (N1 + slice; 3 slices needed a repair call). In total,
  498k prompt + 69k completion tokens for 160 cases, including N1; wall time 170 s.

Threats / limits
- OWASP's "safe" variants are decidable by concrete execution (constant conditions,
  fixed collection contents), so execution is an unusually strong oracle here. On real
  projects, slices will depend on DBs, configuration, and framework state, so there will be
  more fallbacks. The CWE-Bench-Java projects are the real test.
- The mock request encodes one attacker request, including that getParameter(<marker name>)
  returns the test name (the crawler's convention for parameter-name tests). To generalize,
  the LLM should propose the concrete attacker request (an exploit witness) as well.
- Single repetition, 160-case subset.
