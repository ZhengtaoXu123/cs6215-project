# Tiered hybrid and N5-real status (samples 0-2, real projects)

Items are reported items: N1 findings and N4 source-sink alarms are pooled without cross-method
deduplication ("+" concatenates the lists), so precision is per reported item.

| combination | items | TP | precision (variant = TP) | precision (variant = FP) | CVEs detected per sample | with a TP item |
|---|---|---|---|---|---|---|
| N1 | 21.3 ± 1.5 | 15.7 ± 1.2 | 0.73 ± 0.02 | 0.67 ± 0.02 | 2/3, 2/3, 2/3 | 2/3, 2/3, 2/3 |
| N4 | 40.0 ± 7.8 | 21.3 ± 5.5 | 0.53 ± 0.04 | 0.51 ± 0.03 | 3/3, 3/3, 2/3 | 3/3, 3/3, 2/3 |
| N1 + N4 | 61.3 ± 6.4 | 37.0 ± 4.4 | 0.60 ± 0.01 | 0.57 ± 0.02 | 3/3, 3/3, 3/3 | 3/3, 3/3, 3/3 |
| verified only (N1 + N4) | 19.3 ± 4.9 | 14.3 ± 2.5 | 0.75 ± 0.07 | 0.70 ± 0.16 | 2/3, 2/3, 2/3 | 2/3, 2/3, 2/3 |
| H = N1 + verified N4 | 35.7 ± 3.5 | 25.0 ± 2.6 | 0.70 ± 0.04 | 0.64 ± 0.09 | 3/3, 3/3, 3/3 | 3/3, 3/3, 3/3 |

## Per sample

- r0 N1: 20 items, 15 TP, P 0.75 / 0.65, 2/3
- r0 N4: 45 items, 25 TP, P 0.56 / 0.49, 3/3
- r0 N1 + N4: 65 items, 40 TP, P 0.62 / 0.54, 3/3
- r0 verified only (N1 + N4): 25 items, 17 TP, P 0.68 / 0.52, 2/3
- r0 H = N1 + verified N4: 39 items, 26 TP, P 0.67 / 0.54, 3/3
- r1 N1: 23 items, 17 TP, P 0.74 / 0.70, 2/3
- r1 N4: 31 items, 15 TP, P 0.48 / 0.48, 3/3
- r1 N1 + N4: 54 items, 32 TP, P 0.59 / 0.57, 3/3
- r1 verified only (N1 + N4): 17 items, 14 TP, P 0.82 / 0.82, 2/3
- r1 H = N1 + verified N4: 36 items, 27 TP, P 0.75 / 0.72, 3/3
- r2 N1: 21 items, 15 TP, P 0.71 / 0.67, 2/3
- r2 N4: 44 items, 24 TP, P 0.55 / 0.55, 2/3
- r2 N1 + N4: 65 items, 39 TP, P 0.60 / 0.58, 3/3
- r2 verified only (N1 + N4): 16 items, 12 TP, P 0.75 / 0.75, 2/3
- r2 H = N1 + verified N4: 32 items, 22 TP, P 0.69 / 0.66, 3/3

## N5 slice status vs. label (TP / FP), summed over samples

| base | items | verified | unfaithful | compile error | other | removed |
|---|---|---|---|---|---|---|
| N1 | 64 | 15 / 0 | 21 / 6 | 10 / 11 | 1 | 0 / 0 |
| N4 | 120 | 28 / 15 | 15 / 31 | 19 / 10 | 2 | 0 / 0 |

Status values seen: Counter({'unfaithful': 73, 'verified': 58, 'compile_error': 50, 'exec_crash': 2, 'exec_exception': 1})
r0 FPs kept by H: Counter({'N4:different_value': 6, 'N1:never': 2, 'N1:getFile(String)': 1, 'N1:getFile(URI)': 1, 'N1:sanitized': 1, 'N4:source_not_a_path': 1, 'N4:sanitized': 1})
r1 FPs kept by H: Counter({'N1:sanitized': 2, 'N1:never': 2, 'N4:different_value': 2, 'N1:getFile(String)': 1, 'N1:getFile(URI)': 1, 'N4:sanitized': 1})
r2 FPs kept by H: Counter({'N4:different_value': 3, 'N1:sanitized': 2, 'N1:never': 2, 'N1:getFile(String)': 1, 'N1:getFile(URI)': 1, 'N4:sanitized': 1})
