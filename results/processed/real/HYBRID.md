# Tiered hybrid (sample 0, real projects)

| combination | items | TP | precision (variant = TP) | precision (variant = FP) | CVEs detected |
|---|---|---|---|---|---|
| N1 | 20 | 15 | 0.75 | 0.65 | 2/3 (jolokia, spark) |
| N4 | 45 | 25 | 0.56 | 0.49 | 3/3 (jolokia, spark, spark27) |
| N1 + N4 | 65 | 40 | 0.62 | 0.54 | 3/3 (jolokia, spark, spark27) |
| N4, verified only | 19 | 11 | 0.58 | 0.42 | 2/3 (jolokia, spark27) |
| verified only (N1 + N4) | 25 | 17 | 0.68 | 0.52 | 2/3 (jolokia, spark27) |
| **H = N1 + verified N4** | 39 | 26 | 0.67 | 0.54 | 3/3 (jolokia, spark, spark27) |

N4 alarms dropped by H: Counter({'TP': 14, 'FP': 12})
FPs kept by H: Counter({'N4:different_value': 6, 'N1:never': 2, 'N1:getFile(String)': 1, 'N1:getFile(URI)': 1, 'N1:sanitized': 1, 'N4:source_not_a_path': 1, 'N4:sanitized': 1})
