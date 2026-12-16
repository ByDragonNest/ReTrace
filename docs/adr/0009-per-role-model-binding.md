# ADR 0009: Per-role model binding inside the egress profile

Status: **accepted, implemented in batch 24 (2026-12-15)**. Owner decisions D1-D4 below. Amends ADR 0006 §4.
`docs/proposals/2026-12-15-artex-customization-ui.md` (questions D1-D4). If accepted, it amends
ADR 0006 §4 (roles run the same loop, today on the turn's one model) and closes the "routing" part of
ROADMAP P2-S4.

## Context
Today one install has one model: `llm_provider` plus `anthropic_model`, `local_model` or
`openrouter_model` (`reforge/settings.py`). `llm.get_llm()` caches one client per provider name,
and `LocalLLM` always asks for `config.LOCAL_MODEL`. In team mode the lead and every role share
the turn's `ctx` (`agent.run_turn` -> `team.run_role` -> `agent._loop`), so they share the model.

The owner wants a model per role, as ARTEX does (`agents.llm_profile_id`, precedence agent
binding -> task chain -> global, `server/task_llm.go`). ARTEX has no data classification: its
failover pool can move a request to any provider. ReTrace cannot copy that. The model gateway
decides per request, by endpoint, what may leave the machine (`model_gateway.guard`,
`classify_endpoint`, `_ALLOWED_REMOTE`), and that must stay the only place egress is decided.

What already works per step, because `_loop` recomputes it from `ctx` on every step:
`session._model_local`, the context budget (`llm_context.budget_for`), the compact or full prompt
(`_compact(provider)`), the tool menu (`build_tools(..., provider=)`), and usage rows carry
provider, model and role. What does not: the tool menu withholds code tools by provider NAME
(`withheld_tool` -> `is_remote`), not by endpoint; a role's report enters the lead's history
unshaped, and under `hybrid` one report with code in it refuses every later request of a cloud
lead (the reason `withheld_tool` exists).

## Proposal
1. **Where the binding lives.** A setting, `role_models: {name: ref}`, keys `lead`, any role
   name, and `*` (default). A ref is `inherit`, `local:<model>`, `anthropic:<model>` or
   `openrouter:<model>`. Never in a role file's front matter: a role file (built-in or the
   analyst's own in `$REFORGE_STATE_DIR/roles/`) must not be able to route itself to a cloud
   provider. Written through `POST /api/settings` (`settings:write`, administrator-only).
2. **The binding never widens egress.** The settings validator refuses a cloud ref under
   `local_only` and `offline_deterministic`, and a `local:` ref whose endpoint is not loopback or
   a declared `local_model_hosts` entry under `local_only`. The gateway still refuses at call time
   whatever slips through: the validator is for a clear message, the gateway is the control.
3. **No model chooses a model.** `delegate` gets no `model` argument; the lead cannot pick where a
   role runs. Only the operator's settings can.
4. **The tool menu follows the endpoint.** `withheld_tool` and `build_tools` decide with
   `is_own_compute(llm, provider, cfg)` for the role's client, so a `local:` ref on an
   undeclared host loses code tools up front instead of failing at the guard on every step.
5. **A role's report is shaped for its lead.** When the lead's client is remote and the profile
   withholds `derived_analysis` from it, `run_role` classifies the report
   (`classify_result("delegate", ...)`). Above the allowed class, code-shaped lines are elided and
   replaced with "[code elided for a cloud lead: see evidence ids ...]"; evidence ids, titles and
   statuses stay. The elision is recorded in the egress ledger as a shaped send. The stored report
   (`session.role_reports`) keeps the unshaped text for the analyst.
6. **No automatic failover in this ADR.** A role whose model fails returns the failure to the
   lead, as today. A later failover may only move within the same egress class (local to local,
   cloud to cloud) and only along a chain the operator wrote.
7. **Clients by (provider, model).** `get_llm(provider, model)` caches one client per pair;
   `LocalLLM(model=...)`; the Ollama checks (`llm_ollama`, served context, `num_ctx`) are per
   model. `local_num_ctx` stays one value in this ADR.
8. **Records.** The report's reproducibility section lists the model each role ran on; the role
   block in the Assistant and the role report show model, egress class (local, lab, cloud),
   tokens and estimated cost. `project_budget_usd` stays one ceiling for the lead and all roles.

## What this does not do
- No per-role operating profile: the profile is the install's (or, if the owner chooses, the
  project's; question D3). A role cannot be "more cloud" than the profile.
- No load balancing, rotation or pools (ARTEX `llmpool`, `llm_rotate`).
- No per-message model switch in the composer beyond today's `llm_route`.

## Threats and mitigations
- *Code reaches a cloud lead through a local role's summary.* Item 5, then the guard.
- *A role file or a skill routes work to the cloud.* Item 1 and item 3: only settings bind.
- *A lab host that is not declared is treated as local.* Item 4 and `classify_endpoint`.
- *Silent cost growth from a strong model on a chatty role.* Item 8 and the existing ceiling.
- *Memory pressure on a 16 GB laptop.* Two different local models do not stay loaded together;
  each switch reloads one. The settings screen warns when two local refs differ and the endpoint
  is loopback. Not a security issue, but it decides the default (`*: inherit`).

## Open decisions (owner)
See questions D1-D4 in the proposal.

## Consequences
- Tests: a cloud lead never receives a code-shaped role report under `hybrid`; `local_only`
  refuses a cloud ref at save time; a static role bound to a cloud model under `hybrid` is offered
  no code tool; `delegate` has no model argument; usage rows and the reproducibility section name
  each role's model.
- The eval harness must be able to run one benchmark under two bindings, so the gain is measured
  and not assumed.

## Owner decisions (2026-12-15)
- **D1, mixing:** a run is either all local or all cloud, never mixed. In cloud, each role may use a different model. In local, one model (16 GB host).
- **D2, cloud model for a code-reading role:** allowed with a warning when the profile is hybrid (the role loses the decompiler output).
- **D3, scope of a binding:** an install-wide default that a project can override. The egress profile follows the project.
- **D4, failover:** only to a fallback model the user names, of the same class: local to local, cloud to cloud. The report states which model did the work.
