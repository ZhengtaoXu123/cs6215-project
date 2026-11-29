# Instructions for coding agents (Claude Code, Codex, ...)

This repository is the artifact of a taint-analysis study (Tai-e vs. LLM-based analyzers N1-N5).
`README.md` is the full reference; this file is the short path.

## Goal: reproduce the reported results

1. Check the toolchain: `java -version` must be 17 (else set `JAVA_HOME_17`), plus `mvn`, `git`,
   `python3` >= 3.9. No Python packages are needed.
2. `source env.sh` in every new shell.
3. Fast path (no build, no key, about a minute): regenerate the report tables from committed results
   and compare them with the committed versions:
   ```bash
   python3 scripts/aggregate_full.py    # Table 1  -> results/processed/FULL.md
   python3 scripts/aggregate_reps.py    # Table 2  -> results/processed/REPETITIONS.md
   python3 scripts/hybrid_real.py       # Tables 3, 5 -> results/processed/real/HYBRID.md
   python3 scripts/aggregate_cost.py    # Table 4  -> results/processed/COST.md
   git diff --stat results/processed/   # expect no changes
   ```
4. Full path (builds everything, about 1-2 h, mostly Tai-e and N5 compilation):
   ```bash
   scripts/setup.sh && scripts/fetch_real.sh
   export LLM_BASE_URL=http://cache-only.invalid LLM_API_KEY= LLM_MODEL=qwen3.6:35b   # replay from cache
   ```
   then run the commands in README sections "Baseline" and "Neuro-symbolic analyzers", and step 3.
   Cached LLM runs take seconds; Tai-e runs take 5-40 s each, `b0c-1-obj` about 25 min.

## Rules

- Never create, print or commit `.env` or any API key. New LLM calls need the user's own endpoint.
- Do not delete or rewrite `results/raw/llm_cache/`: it is what makes the results reproducible.
- Re-running a pipeline overwrites its result files and their cost fields. Restore the committed state
  with `git checkout -- results/` unless the user wants new results.
- `results/labels/real/labels.json` holds author-verified labels; regenerate it only with
  `scripts/prelabel_real.py`, never edit it by hand.
- `scripts/run_owasp.py --cs 2-obj` runs out of memory by design (documented negative result); do not
  retry it with a larger heap unless asked.
