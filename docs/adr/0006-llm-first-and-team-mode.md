# ADR 0006 — LLM-first findings and team mode

Status: accepted (2026-11-26). Amends ADR 0002 where noted. §1–2 amended by ADR 0007.

## Context
ReTrace exists for the cases where the binary cannot be moved to the analysts' local RE VMs: the
analysis has to run where the binary is, driven by a model (cloud API today, local models as the
direction of travel). The product intent is that the model does the investigative work and writes
the findings. ADR 0002 made the deterministic engine the authority at write time, which inverted
that: a model could only propose prose, and the deterministic analyzers wrote findings on their own.

## Decision
1. `settings.finding_authority` (default `llm`). With `llm`, a finding admitted with origin `llm`
   keeps the status, severity and CVSS vector the model gave it. The deterministic gate still runs
   and its verdict is stored as `deterministic_review` (status it would have allowed, reasons,
   `agrees`), shown to the analyst and to the team lead, never applied. With `deterministic`, ADR
   0002 applies unchanged.
2. Facts stay verified: evidence ids a model cites must exist; unknown ids are moved to
   `unresolved_evidence_refs` instead of being trusted.
3. Deterministic analyzers produce **leads** (`session.leads`) when a model is available. The model
   reviews them (`review_leads`) and records what it stands behind. They become findings through
   the **fallback**: no model configured, the model failed before recording anything, an
   `offline_deterministic` profile, or on demand (`POST /api/projects/{pid}/leads/promote`).
4. **Team mode** (`settings.agent_mode`, overridable per message): a lead agent with a `delegate`
   tool and the project state, and role agents (`reforge/roles/*.md`) that each run the same loop
   with a fresh history and only their servers' tools. Roles share the project, not the
   conversation. A role that needs the operator pauses the turn; `delegate(resume=true)` continues
   its saved conversation.
5. The external-agent bridge (`reforge/agent_bridge.py`, `servers/retrace_mcp.py`) lets another
   harness (Claude Code) use the same project store with the same admission rules.

## Consequences
- The test suite runs with `REFORGE_FINDING_AUTHORITY=deterministic` (conftest) so the fallback stays
  pinned; LLM-first and team behaviour have their own tests.
- Reports show the model's status; where the engine disagrees, `deterministic_review` says so.
- Chat turns no longer default to the cloud route: `llm_route` is `None` (configured provider)
  unless a caller asks for the API explicitly.
- Fixed on the way: CVSS 3.1 PR weights were inverted for Scope Unchanged/Changed in
  `engine/schema.cvss_from_vector` (PR:L/S:U vectors scored high).
