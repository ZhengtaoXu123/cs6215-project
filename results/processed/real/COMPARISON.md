| subject | method | run | alarms | CVE-path alarms | CVE detected | precision (manual) | LLM calls | tokens in+out | time (s) |
|---|---|---|---|---|---|---|---|---|---|
| jolokia | B0a official specs | b0a-ci | 0 | 0 | no | n/a | - | - | 20 |
| jolokia | B0b + a-priori specs | b0b-ci | 0 | 0 | no | n/a | - | - | 17 |
| jolokia | B0c + tuned specs | b0c-ci | 0 | 0 | no | n/a | - | - | 31 |
| jolokia | N1 pure LLM, file by file | n1-qwen3.6-35b-r0 | 6 | 3 | yes | 6/6 = 1.00 | 165 | 250725+4414 | 73 |
| jolokia | N2 (official + LLM specs) -> Tai-e | n2v1-qwen3.6-35b-ci | 32 | 12 | yes | - | - | - | 36 |
| jolokia | N4 = N2 + LLM triage | n3-n2v1-qwen3.6-35b-ci-qwen3.6-35b-r0 | 2 (of 32) | 2 | yes | 2/2 = 1.00 | 32 | 51158+5429 | 63 |
| spark | B0a official specs | b0a-ci | 0 | 0 | no | n/a | - | - | 6 |
| spark | B0b + a-priori specs | b0b-ci | 27 | 15 | yes | - | - | - | 5 |
| spark | B0c + tuned specs | b0c-ci | 27 | 15 | yes | - | - | - | 7 |
| spark | N1 pure LLM, file by file | n1-qwen3.6-35b-r0 | 9 | 2 | yes | 7/9 = 0.78 | 91 | 106668+2346 | 21 |
| spark | N2 (official + LLM specs) -> Tai-e | n2v1-qwen3.6-35b-ci | 150 | 81 | yes | - | - | - | 6 |
| spark | N3 = B0B + LLM triage | n3-b0b-ci-qwen3.6-35b-r0 | 5 (of 27) | 4 | yes | 5/5 = 1.00 | 27 | 74932+5484 | 100 |
| spark | N4 = N2 + LLM triage | n3-n2v1-qwen3.6-35b-ci-qwen3.6-35b-r0 | 38 (of 150) | 13 | yes | 20/38 = 0.53 | 150 | 418715+29427 | 154 |
| spark27 | B0a official specs | b0a-ci | 0 | 0 | no | n/a | - | - | 8 |
| spark27 | B0b + a-priori specs | b0b-ci | 32 | 0 | no | - | - | - | 7 |
| spark27 | B0c + tuned specs | b0c-ci | 32 | 0 | no | - | - | - | 6 |
| spark27 | N1 pure LLM, file by file | n1-qwen3.6-35b-r0 | 5 | 0 | no | 2/5 = 0.40 | 99 | 121144+1757 | 7 |
| spark27 | N2 (official + LLM specs) -> Tai-e | n2v1-qwen3.6-35b-ci | 100 | 60 | yes | - | - | - | 8 |
| spark27 | N3 = B0B + LLM triage | n3-b0b-ci-qwen3.6-35b-r0 | 2 (of 32) | 0 | no | 0/2 = 0.00 | 32 | 88240+5874 | 29 |
| spark27 | N4 = N2 + LLM triage | n3-n2v1-qwen3.6-35b-ci-qwen3.6-35b-r0 | 5 (of 100) | 3 | yes | 3/5 = 0.60 | 100 | 281778+18067 | 54 |

Pooled manual precision over the 3 CVEs (sensitivity: jar-handler variant as TP / as FP)

| method | labelled | precision (variant = TP) | precision (variant = FP) |
|---|---|---|---|
| N1 pure LLM, file by file | 20 | 15/20 = 0.75 | 13/20 = 0.65 |
| N3 = B0B + LLM triage | 7 | 5/7 = 0.71 | 5/7 = 0.71 |
| N4 = N2 + LLM triage | 45 | 25/45 = 0.56 | 22/45 = 0.49 |
