# B0c with cs:2-obj: did not scale (2026-11-15)

`scripts/run_owasp.py --variant b0c --cs 2-obj --xmx 6g --timeout 1800`

- cmdi (251 servlets, the smallest category): OutOfMemoryError after 1428 s with a 6 GB heap.
  Raw log kept outside the repo; the run was aborted before the other categories.
- For comparison, cmdi took 6 s with cs:ci and 54 s with cs:1-obj. 1-obj gave the same TPR as ci and
  0.9 percentage points lower FPR overall (micro), and took about 56x longer in total.
- Conclusion for the study: deeper context sensitivity is not a practical precision lever on this
  subject. The FPs come from path-insensitivity and collection modeling (see FP taxonomy), not from
  context merging.
