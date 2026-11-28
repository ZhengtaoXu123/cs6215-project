| subject | method | run | alarms | CVE-path alarms | CVE detected | precision (manual) | LLM calls | tokens in+out | time (s) |
|---|---|---|---|---|---|---|---|---|---|
| jolokia | B0a official specs | b0a-ci | 0 | 0 | no | n/a | - | - | 20 |
| jolokia | B0b + a-priori specs | b0b-ci | 0 | 0 | no | n/a | - | - | 17 |
| jolokia | B0c + tuned specs | b0c-ci | 0 | 0 | no | n/a | - | - | 31 |
| jolokia | N1 pure LLM, file by file | n1-qwen3.6-35b-r0 | 6 | 3 | yes | 6/6 = 1.00 | 165 | 250725+4414 | 73 |
| jolokia | N1 pure LLM, file by file | n1-qwen3.6-35b-r1 | 6 | 3 | yes | 6/6 = 1.00 | 166 | 255514+3641 | 47 |
| jolokia | N1 pure LLM, file by file | n1-qwen3.6-35b-r2 | 6 | 3 | yes | 6/6 = 1.00 | 165 | 250725+4966 | 48 |
| jolokia | N1 pure LLM, file by file + N5 exec-verify | n5-n1-qwen3.6-35b-r0-r0 | 6 | 3 | yes | 6/6 = 1.00 | 172 | 271332+12303 | 113 |
| jolokia | N4 = N2 + LLM triage + N5 exec-verify | n5-n3-n2v1-qwen3.6-35b-ci-qwen3.6-35b-r0-r0 | 2 (of 32) | 2 | yes | 2/2 = 1.00 | 35 | 63957+12792 | 70 |
| jolokia | N2 (official + LLM specs) -> Tai-e 1-obj | n2v1-qwen3.6-35b-1-obj | 31 | 11 | yes | - | - | - | 59 |
| jolokia | N2 (official + LLM specs) -> Tai-e ci | n2v1-qwen3.6-35b-ci | 32 | 12 | yes | - | - | - | 36 |
| jolokia | N2 (official + LLM specs) -> Tai-e ci | n2v1-qwen3.6-35b-ci-r1 | 40 | 12 | yes | - | - | - | 52 |
| jolokia | N2 (official + LLM specs) -> Tai-e ci | n2v1-qwen3.6-35b-ci-r2 | 2 | 2 | yes | - | - | - | 149 |
| jolokia | N4 = N2 + LLM triage | n3-n2v1-qwen3.6-35b-ci-qwen3.6-35b-r0 | 2 (of 32) | 2 | yes | 2/2 = 1.00 | 32 | 51158+5429 | 63 |
| jolokia | N4 = N2 + LLM triage | n3-n2v1-qwen3.6-35b-ci-r1-qwen3.6-35b-r1 | 4 (of 40) | 2 | yes | 1/4 = 0.25 | 40 | 59671+6334 | 72 |
| jolokia | N4 = N2 + LLM triage | n3-n2v1-qwen3.6-35b-ci-r2-qwen3.6-35b-r2 | 0 (of 2) | 0 | no | n/a | 2 | 3426+378 | 151 |
| jolokia | N4v2 = N2 + triage v2 (same-value check) | n3-v2-n2v1-qwen3.6-35b-ci-qwen3.6-35b-r0 | 1 (of 32) | 1 | yes | 1/1 = 1.00 | 33 | 59765+10749 | 78 |
| spark | B0a official specs | b0a-ci | 0 | 0 | no | n/a | - | - | 6 |
| spark | B0b + a-priori specs | b0b-ci | 27 | 15 | yes | - | - | - | 5 |
| spark | B0c + tuned specs | b0c-ci | 27 | 15 | yes | - | - | - | 7 |
| spark | N1 pure LLM, file by file | n1-qwen3.6-35b-r0 | 9 | 2 | yes | 7/9 = 0.78 | 91 | 106668+2346 | 21 |
| spark | N1 pure LLM, file by file | n1-qwen3.6-35b-r1 | 9 | 2 | yes | 7/9 = 0.78 | 91 | 106668+2344 | 9 |
| spark | N1 pure LLM, file by file | n1-qwen3.6-35b-r2 | 9 | 2 | yes | 7/9 = 0.78 | 91 | 106668+2420 | 33 |
| spark | N1 pure LLM, file by file + N5 exec-verify | n5-n1-qwen3.6-35b-r0-r0 | 9 | 2 | yes | 7/9 = 0.78 | 106 | 174669+30970 | 147 |
| spark | N4 = N2 + LLM triage + N5 exec-verify | n5-n3-n2v1-qwen3.6-35b-ci-qwen3.6-35b-r0-r0 | 38 (of 150) | 13 | yes | 20/38 = 0.53 | 186 | 696207+131429 | 412 |
| spark | N2 (official + LLM specs) -> Tai-e 1-obj | n2v1-qwen3.6-35b-1-obj | 140 | 81 | yes | - | - | - | 17 |
| spark | N2 (official + LLM specs) -> Tai-e ci | n2v1-qwen3.6-35b-ci | 150 | 81 | yes | - | - | - | 6 |
| spark | N2 (official + LLM specs) -> Tai-e ci | n2v1-qwen3.6-35b-ci-r1 | 120 | 72 | yes | - | - | - | 6 |
| spark | N2 (official + LLM specs) -> Tai-e ci | n2v1-qwen3.6-35b-ci-r2 | 120 | 72 | yes | - | - | - | 49 |
| spark | N3 = B0B + LLM triage | n3-b0b-ci-qwen3.6-35b-r0 | 5 (of 27) | 4 | yes | 5/5 = 1.00 | 27 | 74932+5484 | 100 |
| spark | N3 = B0B + LLM triage | n3-b0b-ci-qwen3.6-35b-r1 | 6 (of 27) | 5 | yes | 3/6 = 0.50 | 27 | 74932+5779 | 8 |
| spark | N3 = B0B + LLM triage | n3-b0b-ci-qwen3.6-35b-r2 | 9 (of 27) | 8 | yes | 6/9 = 0.67 | 27 | 74932+5156 | 8 |
| spark | N4 = N2 + LLM triage | n3-n2v1-qwen3.6-35b-ci-qwen3.6-35b-r0 | 38 (of 150) | 13 | yes | 20/38 = 0.53 | 150 | 418715+29427 | 154 |
| spark | N4 = N2 + LLM triage | n3-n2v1-qwen3.6-35b-ci-r1-qwen3.6-35b-r1 | 22 (of 120) | 9 | yes | 10/22 = 0.45 | 120 | 340259+23692 | 75 |
| spark | N4 = N2 + LLM triage | n3-n2v1-qwen3.6-35b-ci-r2-qwen3.6-35b-r2 | 36 (of 120) | 18 | yes | 18/36 = 0.50 | 120 | 340259+22900 | 104 |
| spark | N4v2 = N2 + triage v2 (same-value check) | n3-v2-n2v1-qwen3.6-35b-ci-qwen3.6-35b-r0 | 6 (of 150) | 4 | yes | 4/6 = 0.67 | 153 | 461354+60671 | 144 |
| spark27 | B0a official specs | b0a-ci | 0 | 0 | no | n/a | - | - | 8 |
| spark27 | B0b + a-priori specs | b0b-ci | 32 | 0 | no | - | - | - | 7 |
| spark27 | B0c + tuned specs | b0c-ci | 32 | 0 | no | - | - | - | 6 |
| spark27 | N1 pure LLM, file by file | n1-qwen3.6-35b-r0 | 5 | 0 | no | 2/5 = 0.40 | 99 | 121144+1757 | 7 |
| spark27 | N1 pure LLM, file by file | n1-qwen3.6-35b-r1 | 8 | 0 | no | 4/8 = 0.50 | 99 | 121144+2254 | 0 |
| spark27 | N1 pure LLM, file by file | n1-qwen3.6-35b-r2 | 6 | 0 | no | 2/6 = 0.33 | 99 | 121144+1974 | 10 |
| spark27 | N1 pure LLM, file by file + N5 exec-verify | n5-n1-qwen3.6-35b-r0-r0 | 5 | 0 | no | 2/5 = 0.40 | 55 | 153750+11023 | 53 |
| spark27 | N4 = N2 + LLM triage + N5 exec-verify | n5-n3-n2v1-qwen3.6-35b-ci-qwen3.6-35b-r0-r0 | 5 (of 100) | 3 | yes | 3/5 = 0.60 | 68 | 301049+22775 | 88 |
| spark27 | N2 (official + LLM specs) -> Tai-e 1-obj | n2v1-qwen3.6-35b-1-obj | 80 | 48 | yes | - | - | - | 12 |
| spark27 | N2 (official + LLM specs) -> Tai-e ci | n2v1-qwen3.6-35b-ci | 100 | 60 | yes | - | - | - | 8 |
| spark27 | N2 (official + LLM specs) -> Tai-e ci | n2v1-qwen3.6-35b-ci-r1 | 50 | 30 | yes | - | - | - | 6 |
| spark27 | N2 (official + LLM specs) -> Tai-e ci | n2v1-qwen3.6-35b-ci-r2 | 100 | 60 | yes | - | - | - | 35 |
| spark27 | N3 = B0B + LLM triage | n3-b0b-ci-qwen3.6-35b-r0 | 2 (of 32) | 0 | no | 0/2 = 0.00 | 32 | 88240+5874 | 29 |
| spark27 | N3 = B0B + LLM triage | n3-b0b-ci-qwen3.6-35b-r1 | 3 (of 32) | 0 | no | 0/3 = 0.00 | 32 | 88240+5924 | 17 |
| spark27 | N3 = B0B + LLM triage | n3-b0b-ci-qwen3.6-35b-r2 | 2 (of 32) | 0 | no | 0/2 = 0.00 | 32 | 88240+6130 | 8 |
| spark27 | N4 = N2 + LLM triage | n3-n2v1-qwen3.6-35b-ci-qwen3.6-35b-r0 | 5 (of 100) | 3 | yes | 3/5 = 0.60 | 100 | 281778+18067 | 54 |
| spark27 | N4 = N2 + LLM triage | n3-n2v1-qwen3.6-35b-ci-r1-qwen3.6-35b-r1 | 5 (of 50) | 4 | yes | 4/5 = 0.80 | 50 | 119323+8841 | 29 |
| spark27 | N4 = N2 + LLM triage | n3-n2v1-qwen3.6-35b-ci-r2-qwen3.6-35b-r2 | 8 (of 100) | 6 | yes | 6/8 = 0.75 | 100 | 281778+17929 | 82 |
| spark27 | N4v2 = N2 + triage v2 (same-value check) | n3-v2-n2v1-qwen3.6-35b-ci-qwen3.6-35b-r0 | 0 (of 100) | 0 | no | n/a | 100 | 301578+37294 | 82 |

Pooled manual precision over the 3 CVEs, sample 0 (sensitivity: jar-handler variant as TP / as FP)

| method | labelled | precision (variant = TP) | precision (variant = FP) |
|---|---|---|---|
| N1 pure LLM, file by file | 20 | 15/20 = 0.75 | 13/20 = 0.65 |
| N1 pure LLM, file by file + N5 exec-verify | 20 | 15/20 = 0.75 | 13/20 = 0.65 |
| N3 = B0B + LLM triage | 7 | 5/7 = 0.71 | 5/7 = 0.71 |
| N4 = N2 + LLM triage | 45 | 25/45 = 0.56 | 22/45 = 0.49 |
| N4 = N2 + LLM triage + N5 exec-verify | 45 | 25/45 = 0.56 | 22/45 = 0.49 |
| N4v2 = N2 + triage v2 (same-value check) | 7 | 5/7 = 0.71 | 5/7 = 0.71 |
