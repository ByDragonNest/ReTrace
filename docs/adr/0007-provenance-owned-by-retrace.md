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
   decided per tool, not per server, and per output, by a positive **success predicate** for each
   tool that observes the running target. There is no list of failure strings: a tool without a
   predicate, or an output its predicate does not recognise, is not runtime proof. The
   predicates read the real server output (indented JSON for dict results):
   - x64dbg `BreakAndInspect` / `BreakAtApiAndInspect`: `hit: true` and no `error`;
     `ReadCallArguments`: a non-empty `arguments` list; `WaitForBreak`: `paused: true`;
     `GetCallStack`: a positive `total` or non-empty `entries`; `ReadStringSmart`: a non-empty
     `string`; `MemoryRead`: a hex dump, not a transport failure (`Request failed`, `Error NNN`);
   - Frida `trace_sinks` / `trace_custom_apis`: a `# Trace` report with `events captured` above
     zero (not `frida is not installed`, not `frida: <error>`);
   - Procmon `procmon_query_events`: a positive `count` with events;
     `procmon_behavior_summary`: `events_considered` above zero; the DLL-hijack, insecure-file
     and TOCTOU analyses: their findings header (not their "No …" answer);
   - fuzz `triage_crash`: a `# Triage:` report of a classified fault (a `type:` other than
     `unknown`, or an exit by signal or by a Windows exception code) whose `target:` is the
     project's target binary; a non-zero exit of another binary, an unclassified non-zero exit,
     a hang and "No crash" are not crashes;
   - tshark `transport_security_audit`: its `# Transport-security audit: N item(s)` header with
     N above zero (not `No transport-security weakness observed …`, not a tool error). It
     replaced `tshark_http` / `tshark_dns` / `tshark_conversations` in W4-3.

   The check runs ONCE, on the full tool output, when the host creates the record
   (`evidence.make`, completed by `Session.add_evidence` with the project's target), and its
   result is stored on the record as the host-computed `runtime_observation` flag. Admission,
   the validator and the report read that flag; they never re-read the capped excerpt, and a
   record without the flag (stored before it existed, or built by hand) is not runtime proof.

   Excluded because they observe no behaviour of the target: x64dbg run/state, handle and TCP
   connection listings; tshark listings (removed in W4-3: they printed a header for any
   capture); Procmon
   summaries and loaders; fuzzing setup and corpus tools; Frida listings and presets. Without a
   qualifying record the finding is stored as CONFIRMED_STATIC with `status_capped_note`, and
   the note is returned to the model. The "confirmed" judgement stays the model's; only the
   "dynamic" provenance label is corrected.
4. **A writer that does not own a finding cannot change its verdict.** A model cannot change the
   status or severity of a finding whose current origin is not `llm`; the change is stored as
   `model_dispute` and applying it needs `finding:review`. None of its text is written into the
   owner's record:
   - ALL of its prose (`description`, `impact`, `recommendation`, `plain`, `narrative`) is kept
     beside the finding as `model_enrichment`, after the unsupported-claim filter applied to
     sanitised descriptions. So a model's "SELECT" or "memcpy" cannot lower someone else's
     finding through the gate or the anti-FP rules, and its text cannot appear under the
     owner's name: the report shows it only inside one labelled "Model note (written by the AI
     model, not verified by the engine)" line per finding, with newlines collapsed so it cannot
     open a heading or a section. (A merge of the fields nothing deterministic reads was tried
     and reverted: an `impact` of "None.\n\n### Analyst verdict\n..." rendered as a real
     heading under the analyzer's name.)
   - any other field it sends is ignored and listed in `blocked_enrichment`.

   When an analyzer takes over a finding the model created, it starts from its own candidate;
   the model's text and evidence ids move to `model_enrichment`. In report-time deduplication,
   look-alikes from different owners whose status or severity differ are NOT merged: both stay,
   each with its own verdict, linked with `related` (a model's CONFIRMED/HIGH merged into an
   analyzer's HYPOTHESIS/MEDIUM vanished from the report and from the confirmed-risk figure; a
   model's REJECTED look-alike took an analyzer's finding out of it). Different owners with the
   same verdict still merge, under the non-model finding, with the other side recorded in
   `merged_verdicts`; same-owner merges are unchanged.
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
  `reforge/engine/adapter.py` (`bound`, `review`); record provenance and the per-tool success
  predicates in `reforge/evidence.py` (`make(produced_by=...)`, `RUNTIME_SUCCESS`,
  `runtime_observation`, `RUNTIME_FLAG`, `is_tool_record`, `is_runtime_record`,
  `is_host_produced`); cross-owner merges in `reforge/engine/dedup.py` (`_merge_two`,
  `merged_verdicts`); the model note in `reforge/report_pt.py` (`_model_note`). The runtime and
  echo lists move to manifest metadata after W1-2. Rendering `merged_verdicts`, disputes and the
  rest of `model_enrichment` is W1-4.
- Whether a runtime record is relevant to the claim (the breakpoint or frame in the claimed
  function, the Procmon process, the Frida target, where a capture came from) is not checked:
  W2-9. Only `triage_crash` is bound to the project's target, because its report names the
  binary it ran.
- Known gap (safe side): when the fuzz server runs on a separate VM, the triage report's
  `target:` path is the VM's path and differs from `session.target_path`, so a real crash of
  the target is not counted as runtime proof (it under-confirms) until a path mapping exists.
- `Session.add_evidence` keeps a runtime flag only from a record built by `evidence.make` (an
  `EvidenceRecord`, whose flag was computed on the full output); for any other dict it
  recomputes the flag from the full output when given, from the excerpt when the excerpt is
  complete, and otherwise sets it to false. Records loaded by `Session.from_dict` keep their
  stored flag: a crafted project file is local-storage trust, outside this ADR.
- A record without `produced_by` (stored before this ADR) counts as tool evidence for rule 2 but
  not as host-produced for rule 3.
- A CONFIRMED status inherited from an earlier write, or found while loading a legacy project, is
  capped with a note rather than refused.
- Deterministic analyzer origins (`static_analysis`, `heuristics`, `dynamic_analysis`) are
  engine-authored and keep their inference, including a structured `source_to_sink`.
- Rule 5 at admission level: an analyst write takes ownership and closes a pending dispute;
  `intake.apply_model_dispute()` applies one through the same gate. The route and the UI are W3-2.
- Rule 7 is implemented here only as far as admission needs it (`cvss_justification` maps metric
  to evidence id). The strict CVSS module and `band()` came with W1-7 and "no estimated vector"
  with W1-4 (see the W1-7 notes below).
- Not yet covered: a bridge-posted record counts as tool evidence for rule 2, and whether a cited
  record is relevant to the claim is not checked (W2-9).

## Implementation notes (W1-7)
- `reforge/engine/cvss.py` is the single CVSS scorer (`parse`, `from_metrics`, `check`, `vector`,
  `canonical`, `score`, `band`, `roundup`); the report, admission and the LLM-authority path all
  use it. Parsing is strict: 3.1 only, and unknown, duplicate, missing or invalid metrics and any
  free text (a trailing "(estimated)", spaces, look-alike Unicode letters) are refused. The
  printed vector is always rebuilt from the parsed metrics.
- A `CVSS:3.0/` vector is refused, not rescored as 3.1. Its author chose the metrics under 3.0's
  rules (a different Roundup, and metric guidance 3.1 revised); printing it under a 3.1 label
  would silently change the standard the score claims. The author restates it as 3.1.
- A metric is engine-justified only when it is cited to a tool record with `produced_by: host`
  (`schema.justified_cvss`, `evidence.is_tool_record` and `is_host_produced`). Bridge-posted
  records and records stored before this ADR without a producer never justify a metric. This is
  stricter than rule 7's wording ("maps to a cited evidence id"), on purpose: a bridge record is
  output an external agent chose to post, so citing it certifies the agent's own vector, and a
  record without a producer cannot be told apart from a bridge post. (Both still count as tool
  evidence for rule 2.) A host record supporting the metric, rather than merely existing, is
  W2-9; until then the report says the engine has not verified a model's or analyst's metrics.
- Under deterministic authority a model-owned finding (bridge included) carries no CVSS score,
  whatever its metrics cite. The vector each writer stated is kept, never as a score by itself,
  in `stated_cvss_vector` (canonical when it parses, otherwise the one-lined text, at most 200
  characters) with `stated_cvss_source` (`model`, `bridge`, `analyst` or `analyzer`).
- `cvss_rationale` is stored as one line per metric, at most 300 characters, control and
  invisible format characters removed, for the eight base metrics only; anything dropped or
  clipped is recorded in `blocked_enrichment`. A bare `cvss` number is dropped and recorded.

## Implementation notes (W2-9)
- `reforge/engine/grounding.py` checks the facts a finding states against the binary and the
  project's evidence: `address_in_image`, `function_known`, `callsite_located`,
  `evidence_is_tool_output`, `evidence_relevant`, `runtime_relevant` (W25-5),
  `cvss_consistent`, `cwe_matches_sink`. Each
  result is `{check, ok, detail}` with the value seen, plus a `reason` when it fails. `ok:
  None` means not applicable or unverifiable: anything the engine cannot see, or on which its
  sources disagree (no target, a section header and its segment that disagree, several readings
  of an address, a runtime address, a symbol table that is not a complete ELF `.symtab`, a
  truncated record, runtime API resolution, ordinal-only imports, managed code, a library for
  AV:N, an incomplete xref answer). Only what the engine knows to be wrong is `ok: False`.
- Rule 6: the checks are part of `deterministic_review` (`grounding`), computed by
  `adapter.review` for `llm` and `human` owners at admission (`Session.add_finding`), in the
  report view and in the validator (`Session.grounding_context`). Failed checks lead `reasons`.
  Under LLM authority a failed check sets `agrees: False` and the model's status stands. The
  report prints the failed facts in the engine-review line, and the lead's `project_status` names
  them. Under deterministic authority a failed `address_in_image` or `function_known` caps a
  model-owned finding at HYPOTHESIS, explained in `status_capped_note`. An analyst's finding is
  never capped by the review, only annotated: analysts take runtime addresses outside ReTrace
  (lead's decision, fix round 1). CVSS, CWE and relevance failures never cap. Analyzer-owned
  findings are not reviewed against the engine's own facts. A candidate's own
  `deterministic_review` is stripped at admission, as before.
- What the model reads unframed carries no target text: `reasons` and `status_capped_note` get
  the check's `reason` (fixed wording, check names, numbers ReTrace formatted, `E-` ids). Names
  read from the target (an xref answer's callers, a symbol) stay in the check's `detail`, which
  the report renders through its escaping and the lead's status view frames.
- The gap "a host record counts as rule-2 tool evidence even when the model never read it"
  (W1-1 notes) is addressed by relevance, not by reading. Rule 2 is unchanged. `evidence_relevant`
  fails when every cited record is static code-tool output (Ghidra, the static baseline), read
  whole, and none mentions the claimed address (in any of its forms: as written, preferred
  base, RVA, rebased, Ghidra PIE base), the claimed function or the named sink. ReTrace cannot
  know what a model read: a record that supports the claim is evidence whoever triggered it, and
  one that does not is reported. A runtime record (x64dbg, Frida, Procmon, a capture) is not
  judged by address, because a breakpoint at a function's entry supports a bug deeper in it and
  function bounds are not known. A decompilation is taken to cover addresses up to 0x10000 past
  its function's entry; it prints no addresses, so a claim with an address, or a name on a
  target without a complete symbol table, is unverifiable against it. A bridge-posted or
  unlabelled record never grounds a claim: `evidence_is_tool_output` reports it as unverifiable,
  and no check counts it as support (function names, relevance, runtime citations, capture).
- Located call sites (W2-4) are read from the host Ghidra xref evidence records, not from the
  graph's `FUNCTION_CALLS_IMPORT` edges, because `record_dataflow` writes those edges from the
  model's own claims too. A claimed call site contradicts an answer only when that answer was
  read whole, lists at least one call, did not fill a page, and holds no DATA or other
  non-call reference to the sink.
- Executability comes from what the loader uses: PE section characteristics, the ELF PT_LOAD
  segment. ELF section headers only name an address; a section that disagrees with its segment
  makes the answer unknown, so forged headers cannot turn true code into data.
- An address is read every plausible way (preferred-base VA, RVA, the target's own
  `module.ext+0x..`, Ghidra's default PIE base, first for a `FUN_` name, a runtime base from a
  cited host x64dbg `GetModuleList` naming the target once); readings that disagree, and a bare
  number that maps only as a file offset, are unknown. On a relocatable image (PE DYNAMICBASE or
  relocations, ELF ET_DYN) an address outside it is unknown when a cited host record contains
  it, a host runtime record is cited, it is attached to another module (`mod+0x..`,
  `0x.. in mod`, `mod!0x..`; a module named elsewhere in the location does not count), or it
  has the shape of a 64-bit runtime address (4 GiB and up, user space) and is not within 4 GiB
  of the preferred base, on either side (an invented `0x140099999` on a PE at 0x140000000 stays a failure).
- `function_known` fails on a name only against a complete ELF `.symtab` (mangled names matched
  by their parts, Go `pkg.Func` names as written); a PE without debug symbols, a stripped ELF or
  a Rust v0 binary never fails. A name next to a grounded address is a label. A dotted word is a
  claim only when it is called (`a.b(`), offset (`a.b+0x`) or one of the target's symbols:
  `settings.ini`, `e.g.` and `v1.2` are not functions.
- Cost: the image map is parsed once per file (a bounded read, never an mmap) and warmed in the
  static baseline's worker thread; import facts, record words and xref answers are cached by
  content; an admission reads only the xref answers about the sinks the finding names; the
  validator route runs in a worker thread. The cache is cleared when a project is deleted.
- The anti-FP rule `overflow_from_strcpy_import` is not lifted by any runtime record (lead's
  decision, fix round 3). Two attempts to lift it were bypassable because the model chooses both
  the location and the cited records: any host runtime record, then a "sink-bound" one (a
  BreakAtApiAndInspect hit by the CRT itself, a Frida hook list that only names the sink, a
  breakpoint whose address the model copies into the location, any hex word in the output). The
  follow-up that will lift it binds a runtime record to the call site: a caller or return
  address rebased into the claimed function, a `stopped_at` resolved in the image to the claimed
  call site, or Frida event counts for that call site. Until then the analyst confirms. (Batch
  19 did the first of these for x64dbg: see "Implementation notes (batch 19, P1-2)".)
- Caches: at most 32 record-facts entries and 16 MB of record text, all four caches behind one
  lock; at most 32 host records read per finding, and a finding citing more is unverifiable
  where a name or address could be in the rest; the cited records are read in a worker thread before admission
  (`grounding.prewarm`, from `add_finding` and the bridge); a deleted project's entries alone
  are dropped.
- `severity.norm_severity` reads a numeric score through `cvss.band`. CVSS "NONE" is written
  "INFO", ReTrace's name for 0.0 everywhere (`severity.cvss_band_name`).
- `source_to_sink.compute_confidence` adds "no validation seen" (+0.10) only for a reviewed call
  site (`Chain.callsite_reviewed`). A located xref row is not reviewed. `record_dataflow` counts
  as a review only when the model states `validation_seen` explicitly.
- Still open: deriving source-to-sink from evidence records (the Consequences below still
  apply), and tying a runtime record to the claimed function by its bounds and a capture to
  where it came from, and ruling a runtime record out as another program's (it needs the
  identity of the instrumented image, not its name; done for Frida and triage in batch 18, see
  Consequences). A Procmon record of the target process, a
  Frida trace of the target and a breakpoint, frame or API of the claim are tied by
  `runtime_relevant` (advice only, W25-5, Consequences).

## Implementation notes (W3-2: analyst review actions)
- Route: `POST /api/projects/{pid}/findings/{fid}/review` with `decision` (`accept`, `reject`,
  `reopen`, `apply_dispute`, `dismiss_dispute`, `uncite`), a `reason` of 10 to 2,000 characters,
  `evidence_ids` for `uncite`, and optionally `title`/`location` (two stored findings can share a
  content-derived id) and `seen_updated_at` (409 `finding_changed` when the finding was written
  after the analyst opened it). 409 while a turn runs; every decision and every refusal is
  audited, with the reason's length, not its text (the audit trail outlives the project).
- `finding:review` is in `identity.SESSION_ONLY` (lead's choice in W3-2, beyond the owner's four
  acts of Q1): a decision is printed under the analyst's name and settles the verdict, which is
  the "mark this as a false positive" act this ADR defends against. Under loopback trust alone
  any local process, an agent harness running without its token included, could otherwise sign
  one as the analyst. The harness token never holds it (`HARNESS_PERMISSIONS`). Promoting a lead
  stays `finding:write`: it records an analyzer's unjudged lead and decides nothing.
- **A decision is not authorship (amends the W1-1 note "an analyst write takes ownership").**
  `intake.review_finding`, `apply_model_dispute` and `uncite_evidence` admit the analyst's write
  with origin `human` (`origin_history`) and `keep_owner=True`: the finding keeps its author. Two
  defects of taking ownership are avoided: an analyzer's CONFIRMED_STATIC, re-read as an
  analyst's claim, was bounded to HYPOTHESIS by accepting it (rule 5's bound applies to what an
  analyst *asserts*, and a decision asserts no new proof); and the model's prose, title and
  CVSS were then printed as the analyst's trusted text and "analyst-assessed" vector (R1-24,
  R1-32). The status a decision asks for is re-derived under the author's rules and authority, so
  accepting never changes a status and reopening restores the one the analyst rejected.
- **Decided findings** (`intake.decided`: an `analyst_review` whose decision is `accept`,
  `reject`, `apply_dispute` or `dismiss_dispute`): a model's write is a dispute even on its own
  finding, and an analyzer's re-derivation is held (`origin_history` action `held`). `reopen`
  hands the finding back to its author. So "a model update cannot reopen an analyst-rejected
  finding" holds whoever created it.
- `analyst_review` (`decision`, `reason`, `by` = the principal's subject, `by_name`, `at`,
  `previous_status`, `status`) and `analyst_uncited` are written only by these functions; a
  candidate carrying either is stripped for every origin and, for `llm`/`human`, recorded in
  `blocked_enrichment`. `uncite` removes cited ids, re-derives the finding without them, leaves a
  pending dispute open and decides nothing; the ids stay in `analyst_uncited`, and no later model
  or analyzer write cites them again.
- Analyst Markdown is trusted per authorship, not by the current origin (R1-46): the report
  trusts a finding's text as the analyst's only when the finding is the analyst's, the analyst
  created it, and it is not a legacy record `admit_legacy` stamped `human`. Only the reason of a
  decision is the analyst's text on someone else's finding; it is printed as "**Analyst decision
  (...)**. Reviewed by `<subject>` on <date>: <reason>" in the finding's provenance and as the
  refutation reason in 7C.
- Leads (`reforge/leads.py`): the project payload carries the pending leads with ids (`L-...`),
  `GET .../source-to-sink` returns `located` call sites read from host Ghidra xref records with
  the job's own reader (`grounding.xref_answers`, never the graph's edges, which the model's
  `record_dataflow` also writes), each with an id (`C-...`). `POST .../leads/promote` takes
  `lead_ids` or one `callsite` and re-derives the lead from its id; a promoted call site is a
  static-analyzer HYPOTHESIS (LOW, the sink class's worst case as potential severity) citing the
  xref record. A call site a finding already names by address is not listed.
- Owner decisions (2026-12-03): `finding:review` stays session-only, and "a decision is not
  authorship; the verdict is locked until reopen" is accepted as this ADR's amendment of rule 5.
- Fix round (W3-2 review):
  - Only the stored record reaches the SPA: every `finding` event (the agent, the bridge, the
    static pass, promotions, reviews) carries the admitted record, and the SPA replaces its copy
    with it and ignores an event without the admission stamp. A review names the finding as the
    analyst read it: `title`, `location` and `seen_updated_at` are required, and a finding whose
    id matches but whose title or location does not is refused (409 `finding_mismatch`). Before,
    a harness's posted `id` rode into the case file and redirected the next decision.
  - Report-time deduplication keeps a decided finding apart from an undecided look-alike (and
    two findings decided differently), linked with `related`, never raises a decided base's
    status, and never re-cites an id an analyst removed (`dedup.decision_of`, `_keep_apart`,
    `_merge_two`). With `keep_owner` both look-alikes have the same owner, so the owner test
    alone merged them: the stronger status won, or the rejection hid the look-alike.
  - An id in `analyst_uncited` is filtered from the final evidence of every non-analyst write,
    the analyzer takeover included; `recite` (an analyst decision) cites it again.
  - The status before a rejection is carried as `analyst_review.pre_rejection_status` while the
    finding stays REJECTED (reject again, agree with the rejection, apply a dispute to REJECTED),
    and `reopen` restores it.
  - The analyst is named: the `analyst_name` setting (workstation) or the identity provider's
    `display_name` is stored as `analyst_review.by_name`, printed "Reviewed by <name>
    (`<subject>`)"; `GET /api/whoami` returns it as `reviewer_name`, and the SPA warns before a
    decision when it is empty. "Accept" prints as "accepted the verdict as stated (<STATUS>)",
    and on a rejected finding as "agreed with the rejection", with the analyst named in 7C.
  - A promoted call site is a LOW HYPOTHESIS only with an input source imported, otherwise an
    INFO INDICATOR; its potential severity is its own (the class's worst case is in its
    description), so it does not raise the headline potential risk. The report says it was
    recorded at the analyst's request.
  - Decided hypotheses are not counted as "unvalidated hypotheses" in `findings.validate`.
  - SARIF (W3-6): an analyst-rejected finding should be emitted with a `suppressions` entry
    (`kind: "external"`, `status: "accepted"`, `justification`: the analyst's reason), not
    dropped; an accepted one as a normal result carrying the decision in `properties`.
    Done (reporting follow-ups, 2026-12): `report_pt._analyst_rejected` findings are
    `kind: "review"`, `level: "none"` results under the rule class `ruled-out-by-analyst`, with
    no severity or CVSS and the analyst's reason (masked on the view, inert) as the message and
    the justification; every result carries `properties.analyst_decision`. A REJECTED finding
    no analyst decided (a writer's own) is still listed under `refuted_hypotheses` only.
- Not done, on purpose: an analyst-evidence record type. The cap on an analyst's own CONFIRMED
  comes from the bound on author-written source->sink (Consequences), not from a missing record
  type; pasted output can already be recorded through the bridge (`manual:<label>`, never
  runtime proof). Lifting the cap for an analyst's attested proof changes rule 2 and is the
  owner's decision. An analyst prose edit route does not exist; if one is added, it must record
  per-field authorship so the report keeps labelling the fields the analyst did not write.

## Implementation notes (W3-3: case file, one verdict, proof first)
- The SPA shows one status, the stored one, everywhere (list, case file). The engine's review
  (rule 6) is shown beside it and labelled: from `GET .../validate-findings` (computed now with the
  project's evidence), or from the stored `deterministic_review` until that is loaded. The
  validator's own category (`SUSPICIOUS`, `NEEDS_DYNAMIC_VALIDATION`, "exportable") is no longer a
  second status in the UI; its warnings are listed as "What would strengthen it", without the
  source-to-sink and runtime items for hardening and informational findings.
- `finding_validator.validate_session` keys its results (`by_id`, id -> index, only for an id one
  stored finding has) and each result carries the finding's title and location and `report`: the
  report bucket, the report's CVSS line (`report_pt.cvss_assessment`, R1-29: the SPA no longer
  reads the dropped `cvss` field), and what report-time deduplication merged into it or kept apart
  from it (`merged`, `merged_into`, `related`, R1-10).
- `GET /api/projects/{pid}/evidence/{eid}/raw` (`project:read`, `require_project`, egress class
  `derived` for the harness) returns one record's full stored output, read from the project's own
  evidence directory by id (`agent.stored_output_file`), never from `raw_ref` or the request; 404
  `raw_not_kept` when the output was kept inline only. Redaction: the ingest profile with the
  project's fingerprint key, applied again on every read (idempotent). Raw tool output is the
  evidence, so the outbound profile (hex runs, digests, long tokens) would destroy the proof; ingest
  is the profile the output was stored with, the one the excerpt, Appendix B and the hand-off
  export carry, so a masked value matches across all of them, and a record stored before W1-5 is
  served under today's rules. For the external harness the egress gate adds outbound redaction
  and classes the answer: the route's least class is `derived`, and an answer over 8,000
  characters (`model_gateway.BULK_EXTRACT_CHARS`) is classed `artifact_bytes`, so under the
  `frontier` profile a long output can leave in full (outbound-redacted); under `hybrid` and
  `local_only` every answer of the route is withheld, whatever its length.
- The file is opened without following a link: the evidence directory with
  O_DIRECTORY|O_NOFOLLOW, the file relative to it with O_NOFOLLOW, then `fstat` must show a
  regular file with one hard link (`session.open_evidence_file`). `Session.add_evidence` writes it
  as a new temporary (O_CREAT|O_EXCL|O_NOFOLLOW) renamed over the name, so a link planted at
  `E-NNNN.txt` is replaced, never written through, and it keeps the full output whenever it is
  longer than the excerpt (1,500 characters; before, outputs of 1,501 to 2,000 characters lost
  their rest).
- `GET .../evidence` adds `cited_by` (stored finding ids citing each record, derived on read) to
  the full view; the `view=summary` shape is unchanged.

## Implementation notes (W3-4: report readiness)
- One list, `reforge/readiness.py` (`compute`, `summary`, `warnings`), built on
  `report_pt.report_view`: confirmed vulnerabilities and unconfirmed leads are judged; refuted
  hypotheses and observations block only through a pending model proposal; hardening is one
  advisory count. The Overview tile (`assessment.snapshot()["readiness"]`),
  `GET /api/projects/{pid}/report/readiness` (`project:read`; harness class `findings`, known
  shape: titles, statuses and bands plus fixed wording, the same data as `validate-findings`),
  the preview banner (`POST /api/report/{id}` returns `readiness`, computed on the view the
  returned Markdown was rendered from), `GET /api/report/{id}/validate` (every line a Reports
  row shows, advice on blocked findings included), the report job and the workflow's
  validation phase all read it (R1-22: none of them runs `findings.validate` on stored statuses
  any more; `findings.validate` stays for the report's own appendix, over the view).
- **What blocks** (per report entry): `unjudged`, an unconfirmed lead not `intake.decided`;
  `contested`, `adapter.disagrees` and not decided; `dispute`, a pending `model_dispute` on any
  entry, refuted and observations included (decided or not: applying or dismissing it is the
  decision; the executive summary counts the same disputes); `no_evidence`; `no_location`
  (HIGH/CRITICAL without a precise location; the message says what to do, since the case file
  cannot edit a location). The last two are not lifted by a decision, since a decision asserts
  no proof and supplies no place (W3-2 notes).
- **`no_evidence` reads provenance, not prose.** A model's finding needs at least one
  `evidence_refs` id that resolves to this project's evidence store: `"evidence": ["trust me"]`
  and an `evidence_source` label the model chose are its own words (rule 1). An analyzer's
  written evidence is ReTrace's own deterministic output, and an analyst's is that analyst's
  signed statement (the report names the reviewer), so theirs count.
- **"Contested".** It is the engine's verdict (rule 6) disagreeing with the status the report
  prints, with no analyst decision settling it (rule 5), or a model's proposal on a finding it
  may not change waiting for `finding:review` (rule 4). In practice, under LLM authority, every
  CONFIRMED_STATIC the model wrote is contested: the engine does not derive static proof from a
  model's claim (W2-9 has not landed source-to-sink from evidence records; see Consequences), so
  its review of a model confirmation is at most HYPOTHESIS. Every model static confirmation
  therefore needs an analyst to accept (or reject) it before delivery. Only an analyzer's
  confirmation, or one backed by a runtime record ReTrace observed, reaches the `unreviewed`
  advice (confirmed, the engine agrees, no analyst decision) instead of a blocker. That advice
  stays advice on purpose: the model owns judgement and ReTrace owns provenance, and requiring
  a person on every confirmation the engine agrees with would make the analyst the finder.
  Under deterministic authority `agrees` is always true, so nothing is contested there; a gated
  claim is an unconfirmed lead and blocks as `unjudged`.
- Advice: `unreviewed`, `capped` (`status_capped_note`; the message names the status claimed
  and the one printed, and says so when a CONFIRMED_DYNAMIC claim had no runtime observation
  ReTrace recorded: admission caps that claim under either authority, so the report never prints
  it), `decided_over_engine`, and project-level `no_confirmed`, `coverage_limit`, `truncated`
  (only the host's own marker, `truncated` on the log entry when `mcp_host` cut an output at its
  ceiling and the rest was not kept), `hardening`. No "single source" advice:
  `findings.sources` counts evidence ids, not independent tools, and it fired on nearly every
  confirmation with a promise of corroboration ReTrace cannot check.
- Messages are fixed wording with canonical statuses and bands: no finding text, engine reason or
  model reason is quoted (the title travels in its own field), so the list carries no
  target- or model-written sentence into ReTrace's own.
- Each finding item names the stored finding behind its report entry (`open`: id, title,
  location). `_engine_view` tags each copy with its stored index (`report_pt.STORED_INDEX`);
  `report_view` removes the tag and returns `stored` ({view id: index}). `open` carries the
  stored title and location (the SPA's lookup key; a masked value would miss the finding whose
  title held a secret), which every reader of the list may already read from the stored
  findings; the row prints the item's masked `title`.
- The workflow (`workflow.snapshot`) judges candidates, confirmed and unconfirmed findings on the
  report view, and the validation phase is done when the report exists and nothing blocks. The
  view is memoised per project (`readiness.view`, keyed on `readiness.view_key`: the findings'
  admission stamps, statuses and disputes, the evidence store, the target and the authority),
  since the workflow runs several times per agent step; the readiness count is read only once a
  report exists. `GET/POST .../workflow` run in a worker thread when the memo is stale.
- The application's name: `POST .../upload` records the original file name under the stored
  name (`Session.upload_names`, one clean line: NFC, no control, format, private-use or
  unassigned code points, at most two combining marks per character; last 200 kept; recorded
  again on the fresh project when the first write loses a race), and an artifact upload keeps it
  in its record; `Session.upload_name_for` reads both. `POST .../target` sets
  `Session.target_name` only when the path is one of this project's own uploads, and the
  grounded review counts it among the target's names. The report cover (label phrases quoted),
  the scope table's "Application" row, the Overview and the case file print it; the scope table
  keeps "Stored artefact" (`A-....bin`) for traceability. SARIF and CycloneDX keep the
  artefact's file name (it locates the file the results are about).

## Implementation notes (W4-1: class CVSS guidance)
- Each vulnerability class (`reforge/knowledge/checklists/<class>.md`) carries CVSS guidance per
  verdict severity: `cvss: {SEVERITY: {vector, when}}` and per-metric notes (`cvss_basis`). The
  loader drops an entry whose vector scores outside its own band, so the guidance offered for a
  verdict can never contradict it (`grounding.check_cvss_consistent`).
- `exploitability` offers guidance only when `reachable == "yes"` (rule 7: an unconfirmed finding
  carries no vector), as metrics with their score, never as a vector string, plus the next lower
  entry and its condition (for a memory class, a crash is A:H only). Without a class, or with no
  entry for the verdict's severity, it says to set each metric from the evidence.
- **Guidance is never a score (rule 7, "no vector is ever estimated").** Under LLM authority a
  model vector equal to a guidance vector of the finding's class (named by its `vuln_type` or
  any of its CWE ids) is scored only when `cvss_rationale` covers all eight metrics
  (`knowledge.unscored_starting_point`). A finding that names no class is not compared: the
  guidance includes common vectors (9.8 for unauthenticated network code execution), so the rule
  holds a vector back only as the guidance of the class it was offered for. Otherwise `adapter.review` stores no
  `cvss_score`/`cvss_vector` and the report labels it "Not scored: class starting point, not
  adjusted to evidence". A model that wrote the same vector from its own reading of the evidence
  scores it by saying why for each metric.

## Implementation notes (W4-3: trace leads)
- Scoped Procmon and pcap heuristic results become pending leads with origin `heuristics`
  (`leads.add_heuristic_leads`), citing one evidence record (`heuristics__<kind>_trace`) whose
  text and the leads' text went through the ingest redaction with the project key.
- **Every trace lead is a HYPOTHESIS, never CONFIRMED_\***, and `potential_severity` keeps the
  rule's severity. A trace event shows what the target did (a DLL loaded from ProgramData), not
  the two facts that make it a vulnerability: a non-administrative account can write that
  directory (an installer may have locked it; Defender's platform directory under ProgramData is
  SYSTEM's), and the loading process is privileged or another user's. The lead lists both under
  `missing_validation_steps`, with the User and Integrity columns the trace recorded.
- Enforced server-side, whatever a lead or a caller declares: `engine.intake.admit` stores any
  heuristics-origin write above HYPOTHESIS as HYPOTHESIS with `status_capped_note`, in both
  authority modes, for the automatic fallback (`agent.promote_leads`), the analyst's promote and
  the harness principal (`/leads/promote`). `leads.candidate` also drops a runtime tool name from
  a trace lead's `evidence_source`. The exception to "analyzer origins keep their inference"
  above is therefore: the heuristics origin keeps its inference only up to HYPOTHESIS.
- A capture's leads are not process-scoped: the automatic fallback leaves them pending; the
  analyst's "Record all" promotes them (as hypotheses).
- **Future rule, not implemented:** a trace DLL lead may reach CONFIRMED only with a cited host ACL
  record of the directory (winsec `install_dir_audit` showing a non-administrative write) AND an
  elevated or other-user load in the trace (User / Integrity columns of the cited event). No rule
  ties the two records to one directory and one event yet.
- Known limit: tshark's runtime credit (rule 3) is not bound to the project's own artifacts.
  `transport_security_audit` reads any local capture path it is given (network paths are
  refused), and its header earns the runtime flag whichever capture it read; the audit output
  names only the file's base name. Binding it needs the record's arguments checked against
  `session.artifacts`, as `triage_crash` is checked against the target.

## Implementation notes (batch 19, P1-2: a runtime stop bound to a resolved call site)
The strcpy/memcpy anti-FP rule (`overflow_from_strcpy_import`) is lifted for ONE finding when
ReTrace's own records bind a runtime stop to the call site the finding claims
(`grounding.bind_runtime_callsite`, called by `adapter.review` only when the rule would fire, for
an untrusted author whose provenance has a host runtime record, with a grounding Context). ALL of:

1. **The stop.** A cited host x64dbg `BreakAtApiAndInspect` that hit (its runtime flag) on one
   of the words the rule fired on (`strcpy`, `strcat`, `memcpy`, `sprintf`, compared with the
   `api` it broke on, module and leading underscores dropped; `strcpy_s` is not `strcpy`), at
   the address the debugger resolved for it (`stopped_at` = `breakpoint` = `api_address`), with
   the stack pointer it read (`csp`). It must be one of the provenance's `host_runtime_refs`,
   and the API must have been resolved in a DLL the target imports from (its import table; for
   a UCRT program importing the `api-ms-win-crt-*` API sets, `ucrtbase.dll`). EVERY word the
   rule fired on needs its own bound stop (fix round): a stop on memcpy says nothing about the
   strcpy the same finding names.
2. **The frame.** A cited host `GetCallStack` whose FIRST entry is that stop: `from` the stop
   address and `addr` (the stack slot of the return address) its `csp`. Its `to` is the return
   address in the caller (x64dbg's meaning; the server's docstring since c15d52c).
3. **The base.** A cited host `GetModuleList` naming the target (x64dbg names no image identity,
   so the batch-18 name rule applies: `_same_program` against the target's names, an upload's
   original name included) at exactly one runtime base, and the return address inside the
   target's image (`base + SizeOfImage`). Two bases, or none, bind nothing. When the answer
   gives them, the module's `size` must be the image's SizeOfImage and `entry - base` its
   AddressOfEntryPoint (fix round; the server passes the plugin's module objects through, so the
   keys are the plugin's): a module of that name with another layout is another build.
4. **The call site.** The return address rebased onto the image's preferred base (the base
   Ghidra uses for a PE; other formats are not bound: x64dbg debugs Windows images) is
   executable, and exactly one host Ghidra call site of the same sink lies 2 to 7 bytes before
   it: a `CALL` line of a `get_function_xrefs` answer about the sink, or a `## Caller <name>
   (call site <addr>)` heading of a `decompile_callers` answer outside every code fence. The
   window is the x86/x64 call forms: `call reg` 2-3 bytes, `call rel32` 5, `call [rip+disp32]`
   (an IAT call) 6, a REX-prefixed `call [reg+disp32]` 7. Ghidra records need not be cited: they
   are the project's host records, as for `callsite_located`.
5. **The claim.** That call site's function is the only function the location names (a `FUN_`
   name of an address it names counts), or the location names the call site itself; and the
   location names no other call site of the sink.

Not bound, by construction: a tail call (a `JUMP` reference is not a call site, and no return
frame comes back after a jump); a stop the CRT made (its return address is outside the target);
a stack read at another stop or depth; a call through a thunk Ghidra lists under another name;
an 8-byte call form; two call sites in the window; a location naming two functions; a record a
bridge posted; a `get_xrefs_to` answer (it names an address, not the sink). When ambiguous, the
rule stays. A `decompile_callers` site is the first one per function and does not say call or
jump; it is used, because a jump in the window would still sit in the function the frame returns
into (the call that pushed the return address follows it within 7 bytes), and the frame proves
the sink was called from there.

What the lift does: the rule's cap is not applied, and the finding is capped at **PROBABLE**
instead (`adapter.LIFT_CEILING`, fix round). A binding proves the call site and that the copy
was reached from it with the arguments the stop read; it does not prove the copy overflowed (a
16-byte memcpy into a 64-byte buffer binds exactly as an overflow does). The first version let
the ceiling be whatever the cited records proved, so any reached copy became CONFIRMED_DYNAMIC
(review PoC 1). CONFIRMED_DYNAMIC on top of a lift would need overflow evidence bound to the
same function: a host-recorded fault (0xC0000409 stack-cookie failure, 0xC0000005 access
violation) whose faulting frame or return address lands in the claimed function. No host tool
reports one in a shape ReTrace can pin today (`servers/x64dbg.py` has no exception-event tool;
`x64dbg_last_event` is not exposed), so that step is not implemented: under deterministic
authority a lifted overflow is stored PROBABLE, and under LLM authority a CONFIRMED_DYNAMIC
claim is still a disagreement, by one rank instead of two. The lift never raises a declared
status (a declared HYPOTHESIS stays HYPOTHESIS). The review records
`deterministic_review.antifp_lift = {rule, lifted, detail}` (what bound it, or, when the finding
cites a host stop on the sink, why it was not bound), and a lifted review adds one fixed-wording
reason per bound sink (the sink's canonical word, ReTrace's numbers, `E-` ids) and the PROBABLE
cap's fixed reason. A candidate's own review is stripped at admission as before.

Uncertain until one real x64dbg recording confirms it (OWNER-14): that x64dbg's first call-stack
entry at a breakpoint on an API's first instruction is `{addr: csp, from: cip, to: [csp]}`, and
that `GetModuleList`'s module objects carry `name`, `base`, `size` and `entry` as the server
reads them. If either differs, true positives are not lifted (the rule stays); nothing is
lifted wrongly.

## Consequences
- Some stored findings will be re-derived on their next update and may drop in status. No
  migration is run on load: findings already carrying the admission stamp are left as stored
  until they are next written; the report and the validator already show the engine's verdict.
- `tests/test_agent_bridge.py` and the ADR 0007 tests in `tests/test_finding_admission.py` are
  parametrised over authority.
- Small models will see more refusals on CONFIRMED; W2-3 makes the refusal tell them exactly what
  to fetch.
- A model's finding under deterministic authority, and an analyst's finding under either
  authority, no longer reaches CONFIRMED_STATIC until W2-9 derives source-to-sink from evidence
  records: a source-to-sink dict or source-to-sink prose written by the author does not promote,
  even with a cited host tool record, a precise location and every s2s key filled in. Under LLM
  authority the model's own CONFIRMED_STATIC stands, with the engine's disagreement in
  `deterministic_review`. Findings from the deterministic analyzers are unaffected.
- A rejection always agrees with the engine (`adapter.review`, `adapter.disagrees`), and the
  report shows it as "no objection": the bounded bundle of a model's or an analyst's finding
  holds nothing that says the bug is real (a call site read from `location` only places a lead),
  and no trusted origin emits REJECTED. The rejection side of `engine_disagreements` and
  `model_right` (evals) therefore stays at zero until source-to-sink is derived from evidence
  records; revisit the rule then.

- Whether a cited runtime record is about the claim is advice (`runtime_relevant`, W25-5, R1-01):
  tied (`ok: True`) when a host runtime record observed a process named like the target (a
  Procmon event query or a Frida trace naming one of the target's names, NFC and lower case,
  with an executable extension dropped on one side only; a name is not proof of identity), a
  triage of the target, or an address, API or frame of the claim;
  otherwise unverifiable (`None`). It never fails and never lowers a status, in either
  authority (fix round 1, lead's decision): a process name other than the target's is not proof
  of another program. A query may be filtered to the child an injection started
  (`process_name="cmd.exe"`), a target may relaunch under another name (elevation, a copy in
  %TEMP%, a launcher and its worker), Frida names what the caller passed it (an 8.3 name, a
  symlink), and a delivery may be renamed (`billing.exe.bin`). A record about another program
  may take the runtime proof away from CONFIRMED_DYNAMIC again once the tool reports the
  identity of the image it actually instrumented (Frida's SHA-256 or inode, W25-2): provenance,
  not a guess from a name. A tied runtime record alone does not lift the strcpy/memcpy anti-FP
  rule; only an x64dbg stop bound to the claimed call site does (batch 19, P1-2).
- Runtime proof from another program is not CONFIRMED_DYNAMIC (batch 18, P1-1). When EVERY cited
  host runtime record carries a verified image identity and none can be the target,
  `intake.identity_bound` takes their runtime proof away: the finding is stored as
  CONFIRMED_STATIC with the fixed note "declared CONFIRMED_DYNAMIC, stored as CONFIRMED_STATIC:
  every cited host runtime record ran another program: neither the image the tool verified nor a
  module it lists as loaded has the target's SHA-256 (E-....)" under LLM authority, and capped by
  the gate with the same reason under deterministic authority (analysts' findings too, as rule 3).
  A record without an identity keeps the name rule above; one matching record, or one without an
  identity, keeps the status; nothing is raised.
  - **Where the identity comes from.** The host-computed `runtime_identity` field
    (`evidence.runtime_identity`), read once from the full output when the host creates the
    record (`evidence.make`, `Session.add_evidence`; never from a bridge post or a value the
    caller put on the record), only from a server's own header at a fixed position ahead of any
    text of the model or the target: Frida's line 1 `instrumented: {json}` (the SHA-256, device,
    inode, pid and mode of the file the server hashed after its checks, and the module check;
    numbers, digests and fixed words, under 600 characters, so neither a long title of the
    model's API names nor long module paths or a signing identifier can push it out of reach;
    the title is line 2, the image's name, path and signing line 3, and each API name in a
    `trace_custom_apis` title is capped at 64 characters, eight shown), and triage's `sha256:`
    line right after `target:` (the digest the fuzz server read through the checked descriptor
    and matched against the host's per-call record; that record is sent as the call's `_meta`
    and not kept, so the server's echo is what is stored).
  - **The module check.** Frida asks the instrumented process for its loaded modules (waited
    for at most 5 s) and compares each module file with the target the host's per-call record
    names (by size, then SHA-256; network and device paths are never opened). The list is the
    target process's own answer and unverified: it can tie a trace to the target only through a
    hash the server read from the file, and rule the target out only when every listed module
    was compared (`checked: all`); a late, cut or partly unreadable list is `partial` and decides
    nothing. A module with the target's SHA-256 counts for any kind of target (a library inside
    a host process, the main image listed among the modules).
  - **When the image's own hash decides.** Another program only when the target is a known
    executable (a PE without the DLL flag, an ELF ET_EXEC, a Mach-O MH_EXECUTE) or the module
    check is complete. A PE DLL, an ELF shared object (ET_DYN, with or without an interpreter:
    libc.so.6 and Qt's libraries have one) and a Mach-O dylib or bundle need the complete module
    check.
  - **Mach-O: a mismatch is no identity** (option B of the batch-18 review). `codesign -s -`,
    which macOS needs to run or instrument a copy and which the fuzz server's own advice
    suggests, changes the file's SHA-256, so a mismatch on a Mach-O target proves nothing and
    the name rule applies; a match still ties. A signature-insensitive digest (the file without
    its `LC_CODE_SIGNATURE` blob, the load commands normalised) was not adopted in this round:
    re-signing an unsigned file adds a load command and pads `__LINKEDIT`, a fat file's offsets
    move, and the server and the engine would need one shared normaliser; a normaliser that
    misses a case caps a true finding.
  - **The target's SHA-256** is the target file's as it is now: the static baseline's hash only
    while the file is the version it was taken of (`target_profile.file_version`, recorded by
    `_ensure_static`, which drops the old hash when it starts), otherwise the file is hashed
    (`binary_identity.file_digest`: one descriptor, no final link, a regular file, at most
    1 GiB, cached per version; `grounding.prewarm` hashes it in a worker thread before an
    admission that cites an identified record). Without a grounding context or a readable
    target the rule is not applied. Admission, the report view, the validator, the model's
    advice (`agent._evidence_gaps`) and the hand-off export (`counts_as_runtime_proof`,
    `ran_another_program`) apply the same rule.
  - **Known limits:** x64dbg and Procmon records carry no identity (name rule); module files
    are hashed at the end of the trace window, so a library file replaced after it was loaded is
    the residual, as for the main image on macOS and Windows; a re-signed PE (Authenticode)
    also changes its hash and is capped like another program (rare in practice: a PE runs
    unsigned); the per-record labels of the client report and SARIF still say "runtime
    observation" (the finding's note and the engine-review reasons name the mismatch).

**Release note.**
- The report and the validator show the lower, evidence-derived verdict immediately, for every
  finding; only the status stored on the finding waits for its next update.
- Existing CONFIRMED_DYNAMIC findings that do not cite a runtime record produced by ReTrace
  itself drop to CONFIRMED_STATIC on their next update. Evidence recorded before this release
  carries no runtime flag, so a dynamic confirmation needs the runtime tool to be run again.
- A model's text about a finding it does not own (description, impact, recommendation) no
  longer replaces or extends the owner's text; it appears in the report as one labelled model
  note per finding.
- A model's finding and an analyzer's look-alike with a different status or severity are now
  two report entries instead of one merged entry.
- Legacy findings with no origin are treated as analyst findings, so the fingerprints and
  evidence bundles stored on them are stripped. For example, an old library finding with two
  fingerprints loads as INDICATOR instead of PROBABLE.
- Analysts who gathered proof outside ReTrace will see their CONFIRMED findings capped until an
  analyst-evidence record type exists.

## Alternatives rejected
- Re-apply the deterministic cap to the model's own findings: reverses ADR 0006.
- Refuse every model CONFIRMED: removes the authority the product is built around.
- An LLM injection detector: a model reading the same hostile text gives no structural guarantee.
