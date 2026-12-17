# ADR 0008: Plan-scoped approval for a runtime check

Status: **accepted (owner decisions 2026-12-16, below), implemented in batch 25 (9f23bba)**. Interpretations at integration: CONFIRMED_STATIC counts as an open lead; library (host-process) targets get no plan; a plan belongs to the role that proposed it. It amends the approval rules in `policy.requires_approval` and the
owner decision of 2026-12-01 ("running the target always asks, in every safety mode").

## Context
Today an approval covers one tool call. In `assisted` mode every `dynamic_execution` and
`sensitive_read` call shows a card. Every call that runs the target shows one in every mode
while no VM isolates it (`policy.UNISOLATED_REASON`, decision of 2026-12-01). A runtime check of
one static lead takes several such calls: set a breakpoint and run, read the arguments at the
call site, read the destination buffer, maybe run again with another input.

A real owner run (`docs/proposals/2026-12-15-real-run-and-artex.md`) showed the cost:
- Of the last 200 tool calls, 3.5% were x64dbg and 94% were Ghidra.
- An unanswered card blocked every later gated call in the turn (`agent._approval_unanswered`).
- Several HIGH static leads never got a runtime check.

Batch 21 removed the cards that protected nothing:
- state and inventory reads became `safe_read`;
- the host gate refuses calls when the wrong program is loaded, before any card is shown;
- the operator can attach a note to a decision.

What remains is one card per run or read. The analyst has to judge each card one at a time,
without seeing the check it belongs to.

ARTEX, a penetration-testing agent studied in the same proposal, approves a **plan** rather than
a call. ReTrace can take the shape of that idea, adapted to a debugger on the analyst's machine,
without its autonomy.

## Proposal
1. **The model proposes a runtime plan through a new host tool, `propose_runtime_plan`.** The
   tool is host-owned and does not belong to any MCP server. A plan has these fields:
   - `finding_id`: the lead it checks, which must exist and be open;
   - `hypothesis`: one line of model text, shown framed as unverified;
   - `target_sha256`: filled in by the host from the project, never by the model;
   - `breakpoints`: up to 8 addresses or `module!api` names;
   - `reads`: up to 8 entries, each an `{address or register-relative expression, max_bytes ≤ 4096}`;
   - `tools`: a closed list taken from an allow-list. Today that list would be
     `BreakAtApiAndInspect`, `BreakAndInspect`, `ReadCallArguments`, `ReadStringSmart`,
     `MemoryRead`, `DebugRun`, `WaitForBreak` and `GetCallStack`;
   - `max_runs`: the number of run-class calls allowed (default 3, upper bound set by the owner);
   - `expires`: the end of the turn, or N minutes, whichever comes first.
2. **One card shows the whole plan.** It lists the lead, the hypothesis, the file and its
   SHA-256, every address, every tool and the run budget. For an unisolated target it also shows
   `UNISOLATED_REASON` once, covering all runs in the plan. The operator can approve, deny, or
   approve with a note. They can also **narrow** the plan before approving it: lower
   `max_runs`, or drop addresses or tools. They can never widen it.
3. **ReTrace enforces the plan; the model does not.** While a plan is active, the host checks
   every x64dbg call against it.
   A call runs **without a card** only when all of these hold:
   - the tool is in the plan's tool list;
   - every address the call names is in the plan;
   - read sizes are within the plan's bounds;
   - the target gate passes: the debuggee is loaded and its SHA-256 matches;
   - the run budget is not spent.

   Any other call falls back to the normal per-call card. A plan that does not cover a call
   never refuses it on that ground.
   A plan **ends** when its run budget is spent, when it expires, when the target gate sees
   another file or no debuggee, or when the operator revokes it. A revoke button stays visible
   while the plan is active.
4. **Writes are never in a plan.** These always keep a card per call, in every mode:
   - `write_or_patch`: patching, setting registers, writing memory;
   - `network`;
   - spawning another binary.

   Inputs do not bind a plan; each change asks on its own card (batch 30: the debuggee's command
   line, staged input files, disabling breakpoints). The plan records the input set it was
   approved with, and each call the set it ran with.
5. **Audit and report.**
   - The approval records the plan's hash, the decision, the note's HMAC (as in batch 21), and
     what the operator narrowed.
   - Each call made under the plan logs `plan_id`.
   - The investigation log and the report show "run under plan P-…, approved by the operator at
     …", so a reviewer can see what was authorised and what ran.
6. **Nothing changes for evidence.** A CONFIRMED_DYNAMIC still needs a host runtime record that
   passes the success predicate (ADR 0007). Approving a plan never confirms anything.

## What this does not do
- It does not skip approval: the operator still decides, once per check instead of once per call.
- It does not create an autonomous mode and does not change `autonomous`. The question of a
  disposable VM (Q5 in the backlog) is separate. That question takes the operator out of the
  loop; this ADR keeps the operator in it.
- It does not let the model widen a plan. A new address means a new plan or a per-call card.
- It does not cover Frida or fuzzing in the first version. Each of those would need its own
  allow-list and bounds.

## Threats and mitigations
- **Prompt injection from the target steering the plan.** A string in the binary could push the
  model to propose a broad plan. Mitigations:
  - the plan is shown whole and is bounded: at most 8 addresses, a closed tool list, and a small
    `max_runs`;
  - the operator can narrow it;
  - target text appears only framed as unverified.
- **Running the target unisolated N times on one approval.** This is the real change from the
  2026-12-01 decision. The card states it explicitly, and `max_runs` limits it. The owner decides
  the upper bound.
- **A wrong or swapped debuggee.** The batch 21 gate checks the SHA-256 before each call. A
  mismatch ends the plan. When x64dbg runs in a VM the hash is "unverified", so the plan can only
  bind to the file name (see "Open decisions").
- **A stale plan.** It expires at the end of the turn and is never persisted across restarts.

## Open decisions (owner)
1. Accept plan-scoped approval for x64dbg runtime checks, as an amendment to the 2026-12-01 rule?
2. The upper bound of `max_runs` (proposed: default 3, maximum 5).
3. Should plans be available in `assisted` only, or also in `safe`? `safe` currently gates every
   non-read action. The proposal is `assisted` only.
4. With x64dbg in a VM (image hash "unverified"), may a plan run on a file-name match alone, or
   should it require a verified hash, which would make plans unavailable in that setup?
5. Default expiry: end of turn, or a fixed time such as 15 minutes?

## Consequences
- Implementation:
  - `policy.py`: a plan check before `requires_approval`;
  - `agent.py`: the plan tool, enforcement, and an end-of-plan event;
  - `session.py`: plan state;
  - `server.py` / `route_policy.py`: a plan route for decide, narrow and revoke;
  - `web/app.js`: the plan card;
  - report and export: plan provenance.
- Tests:
  - a call outside the plan gets a card;
  - a plan cannot be widened;
  - a mismatched SHA-256 ends the plan;
  - writes always get a card;
  - expiry and revoke work;
  - a planted string cannot change the plan's bounds.
- `docs/threat-model.md` TB-3 and the 2026-12-01 decision record are updated when the ADR is
  accepted.

## Owner decisions (2026-12-16)
1. **Accepted.** Plan-scoped approval for x64dbg runtime checks amends the 2026-12-01 rule: running
   the target still always asks, but one card can approve one bounded plan instead of each call.
2. **`max_runs`:** default 3, maximum 5.
3. **`assisted` only.** In `safe` every gated call keeps its own card.
4. **x64dbg in a VM:** a plan may run on a file-name match when the image hash is "unverified".
   The card must say so plainly ("file matched by name only, hash not verified"), the plan record
   and the report carry `image_verified: false`, and a name mismatch still refuses (batch 22 warns
   only; inside a plan it refuses).
5. **Expiry:** the end of the turn or 15 minutes, whichever comes first.
