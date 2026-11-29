# Repetitions (samples 0, 1, 2; temperature 0)

The SoCLaaS endpoint is not deterministic at temperature 0, so each sample index is an
independent run of every LLM stage (spec inference, detection, triage, slicing).
Values: mean ± sample standard deviation over the samples that exist.

## OWASP Benchmark (160 cases, micro)

| method | samples | TPR | FPR | precision | F1 |
|---|---|---|---|---|---|
| N1 pure LLM | 3 | 0.983 ± 0.007 | 0.392 ± 0.019 | 0.715 ± 0.009 | 0.828 ± 0.005 |
| N5 = N1 + exec-verify | 3 | 0.975 ± 0.013 | 0.004 ± 0.007 | 0.996 ± 0.007 | 0.985 ± 0.007 |
| N2 LLM specs -> Tai-e | 3 | 0.508 ± 0.007 | 0.467 ± 0.014 | 0.521 ± 0.004 | 0.515 ± 0.002 |
| N3 = B0b + triage | 3 | 0.312 ± 0.000 | 0.100 ± 0.013 | 0.758 ± 0.023 | 0.443 ± 0.004 |
| N3 = B0c + triage | 3 | 0.438 ± 0.013 | 0.171 ± 0.014 | 0.719 ± 0.022 | 0.544 ± 0.016 |
| N4 = N2 + triage | 3 | 0.492 ± 0.019 | 0.250 ± 0.033 | 0.663 ± 0.035 | 0.565 ± 0.024 |

## Real projects (3 CVEs)

Precision is pooled over the 3 subjects with the manual labels (all 348 author-verified;
B0b/B0c and N2 alarms were labelled in round 3, see results/labels/real/REVIEW_round3.md).

CVEs detected: an alarm's path contains a fixed method (fix hit). With a TP alarm: at least one
such alarm is labelled TP.

| method | samples | CVEs detected per sample | with a TP alarm | kept alarms | precision | unlabelled |
|---|---|---|---|---|---|---|
| B0b (hand-written specs) | 1 | 1/3 | 1/3 | 59.000 (n=1) | 0.254 (n=1) | 0 |
| B0c (tuned specs) | 1 | 1/3 | 1/3 | 59.000 (n=1) | 0.254 (n=1) | 0 |
| N1 pure LLM, file by file | 3 | 2/3, 2/3, 2/3 | 2/3, 2/3, 2/3 | 21.333 ± 1.528 | 0.734 ± 0.018 | 0 |
| N2 LLM specs -> Tai-e | 3 | 3/3, 3/3, 3/3 | 3/3, 3/3, 2/3 | 238.000 ± 38.575 | 0.311 ± 0.061 | 0 |
| N3 = B0b + triage | 3 | 1/3, 1/3, 1/3 | 1/3, 1/3, 1/3 | 9.000 ± 2.000 | 0.531 ± 0.191 | 0 |
| N4 = N2 + triage | 3 | 3/3, 3/3, 2/3 | 3/3, 3/3, 2/3 | 40.000 ± 7.810 | 0.528 ± 0.039 | 0 |
