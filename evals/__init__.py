"""Agentic evaluation harness: does the model, driving the MCP tools, find the vulnerabilities
that are there without inventing ones that are not?

`benchmarks/` measures the deterministic path. This package measures the LLM-first path: it runs
`reforge.agent.run_turn` (single or team mode) against a scenario (a target, a taped MCP host and
a ground-truth file with decoys) and scores what the model recorded. No LLM judge: matching is a
CWE set intersected with a location.

Layout:
    adapters.py   model adapters (scripted, recording, replay, live) and the taped MCP host
    scenario.py   scenario, tape and catalogue loading; synthetic targets; injection expansion
    catalog_sync.py  the tool catalogues, generated from what the bundled servers advertise
    corpus.py     the vulnerable-program corpus (targets/): tapes, variants, provenance
    truth.py      ground truth with decoys, and the deterministic matcher
    harness.py    one run: temporary state, session, host, registry, the agent turn, observation
    score.py      metrics for one run
    stats.py      spread and the paired bootstrap used by compare
    compare.py    `python -m evals.compare`: verdict table against a baseline, and the CI gate
    run.py        `python -m evals.run`: run scenarios with a model, write results, compare

Nothing here is package data: `evals/` is excluded from the wheel (`scripts/build_release.py`,
FORBIDDEN_PARTS). No module in this package imports `reforge` at import time of `evals/__init__`,
so `evals.run` can point REFORGE_STATE_DIR at a temporary directory before ReTrace is imported.
"""

#: Bumped when a metric's definition changes, so a comparison across definitions is refused.
HARNESS_VERSION = "3"
