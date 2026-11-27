# ADR 0007 — The model owns judgement; ReTrace owns provenance

Status: accepted (2026-11-27). Amends ADR 0006 §1–2.

## Context
ADR 0006 gave the model authority over status, severity and CVSS, and kept the deterministic gate
as a stored review. Three things have been reproduced:
- admission trusted proof fields a candidate supplied about itself (`evidence_bundle`,
  `runtime_observed`, a declared CONFIRMED_DYNAMIC, `evidence_source: x64dbg` plus the word
  "runtime" in the prose);
- an LLM update could overwrite and reject a finding of any origin, including an analyst's;
- the review then agreed with the fabricated result.

This happened in both authority modes, and a string in the target could trigger it (sources:
`docs/proposals/2026-11-26-deterministic-engine-gate-requires-evidence.md`,
`docs/proposals/2026-11-26-security-reviewer-finding-integrity-under-llm-authority.md`).

## Decision
1. **Provenance is never taken from a candidate.** For `llm` and `human` origins (the external
   bridge admits as `llm`), admission strips `evidence_bundle` promoting keys, `runtime_observed`,
   `fingerprints` and any `source_to_sink` confirmation flag, and records each in
   `blocked_enrichment`. A `source_to_sink` dict or source-to-sink prose written by these authors
   is kept for display but never feeds a promoting key. Provenance is derived only from evidence
   records ReTrace holds. Each record carries `produced_by: host | bridge`, and that label never
   changes: a bridge record is never relabelled `host`, and a host tool call always gets a host
   record of its own (evidence is deduplicated only within the same producer and tool).
2. **CONFIRMED_\* needs at least one cited evidence id that resolves to a tool record** (not `llm`,
   not `user`, not a server that only echoes its caller's arguments). Without one, admission
   refuses a model's claim: the model gets a tool error naming the gap, the bridge gets 422, and
   nothing is stored. The check runs inside `admit()` in both authority modes.
3. **CONFIRMED_DYNAMIC also needs a cited runtime record with `produced_by: host`.** "Runtime" is
   decided per tool, not per server: only tools that observe the running target qualify (x64dbg
   break-and-inspect captures, call arguments, registers and memory of a stopped debuggee; Frida
   traces; Procmon event queries over a capture; a triaged fuzzing crash; tshark traffic of the
   target), and only when the output observed something (not "no capture loaded", "no events",
   "not debugging", "not found"). Setup checks, status, listings and help never qualify. Without
   such a record the finding is stored as CONFIRMED_STATIC with `status_capped_note`, and the
   note is returned to the model. The "confirmed" judgement stays the model's; only the "dynamic"
   provenance label is corrected.
4. **A writer that does not own a finding cannot change its verdict.** A model cannot change the
   status or severity of a finding whose current origin is not `llm`; the change is stored as
   `model_dispute` and applying it needs `finding:review`. Its prose may still be merged, but if
   re-evaluating the finding with that prose would lower it (anti-false-positive rules read the
   description), the lowering is not applied either: it is recorded as a gate-induced dispute.
   `origin_history` records every writer instead of `origin` being overwritten; the creator's
   entry is never evicted. Report-time deduplication never merges a REJECTED finding with a live
   finding of another owner.
5. **Analyst decisions** (`origin: human`, `finding:review`, mandatory reason) can accept, reject
   or reopen. Accept follows rules 2–3 and never raises a status above what the cited evidence
   supports. An analyst's write is not refused like a model's claim: it is capped by the
   deterministic gate, whose ceiling is bounded by the same evidence rules, and the cap is
   explained in `status_capped_note`. A model update cannot reopen an analyst-rejected finding.
6. **`deterministic_review` is the only engine verdict.** It is computed from evidence (the gate
   ceiling now, plus grounding checks in W2-9), and `finding_validator` and the report view are
   views of it, computed with the project's evidence and the current authority setting (a stored
   `status_authority` flag does not override it).
7. **CVSS:**
   - a vector is engine-justified only when each metric maps to a cited evidence id;
   - model or analyst vectors are shown with their source and a per-metric rationale;
   - unconfirmed findings carry no vector;
   - no vector is ever estimated.

Within these rules the model keeps the judgement ADR 0006 gave it: whether a finding is real, its
severity, and its CVSS vector.

## Implementation notes (W1-1)
- Rules 1–4 live in `reforge/engine/intake.py` (`strip_proof_fields`, `provenance`, `admit`,
  `EvidenceRequired`, `engine_review`, `engine_view`); the evidence-bounded ceiling in
  `reforge/engine/adapter.py` (`bound`, `review`); record provenance and the per-tool runtime
  list in `reforge/evidence.py` (`make(produced_by=...)`, `RUNTIME_TOOLS`, `is_tool_record`,
  `is_runtime_record`, `is_host_produced`). The runtime and echo lists move to manifest metadata
  after W1-2.
- A record without `produced_by` (stored before this ADR) counts as tool evidence for rule 2 but
  not as host-produced for rule 3.
- A CONFIRMED status inherited from an earlier write, or found while loading a legacy project, is
  capped with a note rather than refused.
- Deterministic analyzer origins (`static_analysis`, `heuristics`, `dynamic_analysis`) are
  engine-authored and keep their inference, including a structured `source_to_sink`.
- Rule 5 at admission level: an analyst write takes ownership and closes a pending dispute;
  `intake.apply_model_dispute()` applies one through the same gate. The route and the UI are W3-2.
- Rule 7 is implemented here only as far as admission needs it (`cvss_justification` maps metric
  to evidence id). The strict CVSS module, `band()` and "no estimated vector" are W1-7.
- Not yet covered: a bridge-posted record counts as tool evidence for rule 2, and whether a cited
  record is relevant to the claim is not checked (W2-9).

## Consequences
- Some stored findings will be re-derived on their next update and may drop in status. No
  migration is run on load: findings already carrying the admission stamp are left as stored
  until they are next written; the report and the validator already show the engine's verdict.
- `tests/test_agent_bridge.py` and the ADR 0007 tests in `tests/test_finding_admission.py` are
  parametrised over authority.
- Small models will see more refusals on CONFIRMED; W2-3 makes the refusal tell them exactly what
  to fetch.
- Under deterministic authority a model's or an analyst's finding no longer reaches
  CONFIRMED_STATIC on its own source-to-sink words; it gets there again when W2-9 derives
  source-to-sink from evidence records. Under LLM authority the model's CONFIRMED_STATIC stands,
  with the engine's disagreement in `deterministic_review`.

**Release note.**
- Existing CONFIRMED_DYNAMIC findings that do not cite a runtime record produced by ReTrace
  itself drop to CONFIRMED_STATIC on their next update.
- Legacy findings with no origin are treated as analyst findings, so the fingerprints and
  evidence bundles stored on them are stripped. For example, an old library finding with two
  fingerprints loads as INDICATOR instead of PROBABLE.
- Analysts who gathered proof outside ReTrace will see their CONFIRMED findings capped until an
  analyst-evidence record type exists.

## Alternatives rejected
- Re-apply the deterministic cap to the model's own findings: reverses ADR 0006.
- Refuse every model CONFIRMED: removes the authority the product is built around.
- An LLM injection detector: a model reading the same hostile text gives no structural guarantee.
