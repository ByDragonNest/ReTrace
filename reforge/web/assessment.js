/* ================================================================
   ReTrace — Assessment, Security posture and Reports views.

   Everything rendered here comes from GET /api/projects/{id}/assessment, a deterministic
   snapshot of real session state. Where a value is unknown the UI says so ("—", "not analyzed")
   rather than showing a plausible-looking number: a vulnerability dashboard that guesses is worse
   than no dashboard at all.

   Depends on globals defined by app.js: $, esc, api, apiErrorText, apiErrorHtml, switchTab,
   sessionId, sendPromptSafe, fmtBytes, downloadText, generateReport, runPlaybook,
   exportGraphArtifact, downloadApi.
   ================================================================ */

/* ---------- shared formatting ---------- */

const RISK_COPY = {
  CRITICAL: { label: "Critical", tone: "crit" },
  HIGH:     { label: "High",     tone: "high" },
  MEDIUM:   { label: "Medium",   tone: "med" },
  LOW:      { label: "Low",      tone: "low" },
  INFO:     { label: "Info",     tone: "info" },
  NONE:     { label: "None confirmed", tone: "ok" },
  UNKNOWN:  { label: "Not assessed", tone: "unknown" },
  /* No code of the target was examined (report_pt.NOT_ASSESSED): not a clean NONE. */
  NOT_ASSESSED: { label: "Not assessed", tone: "unknown" },
};

/* Severity is never communicated by colour alone: every band is spelled out.
   The four-block meter that used to sit beside the word said the same thing
   twice, so the word carries it on its own. */
function titleCase(s){ s = String(s || ""); return s.charAt(0) + s.slice(1).toLowerCase(); }

const PRIORITY_COPY = { p0: "Do first", p1: "High value", p2: "When convenient", p3: "Optional" };

function pct(v) { return v === null || v === undefined ? "—" : `${v}%`; }
function num(v) { return v === null || v === undefined ? "—" : String(v); }

function shortHash(h) {
  if (!h) return "";
  return h.length > 24 ? `${h.slice(0, 12)}…${h.slice(-8)}` : h;
}

function copyChip(value, label) {
  if (!value) return "";
  return `<button class="copy-chip" type="button" data-copy="${esc(value)}" title="Copy ${esc(label)}">`
    + `<span class="copy-chip-k">${esc(label)}</span>`
    + `<code>${esc(shortHash(value))}</code>`
    + `<span class="copy-chip-ic" aria-hidden="true">⧉</span></button>`;
}

/* Delegated copy handling — one listener for every copy chip the app ever renders. */
document.addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-copy]");
  if (!btn) return;
  try {
    await navigator.clipboard.writeText(btn.dataset.copy);
    btn.classList.add("copied");
    setTimeout(() => btn.classList.remove("copied"), 1100);
  } catch (err) {
    /* Clipboard blocked (insecure context or denied permission): select the text instead so the
       operator can still copy it by hand, rather than failing silently. */
    const r = document.createRange();
    r.selectNodeContents(btn.querySelector("code") || btn);
    const sel = window.getSelection();
    sel.removeAllRanges(); sel.addRange(r);
  }
});

/* ---------- empty / error states ---------- */

function loadingSkeleton(blocks){
  const rows = Array.from({length: blocks || 3}, () => `<div class="skel skel-block"></div>`).join("");
  return `<div class="skeleton-stack" aria-busy="true" aria-live="polite">${rows}</div>`;
}

function emptyState(iconName, title, body, actions) {
  const btns = (actions || []).map(a =>
    `<button class="${a.primary ? "solid-btn" : "btn-sm"}" type="button" data-empty-action="${esc(a.view || "")}"
       ${a.prompt ? `data-empty-prompt="${esc(a.prompt)}"` : ""}>${esc(a.label)}</button>`).join("");
  return `<div class="empty-state">
    <div class="empty-state-ic">${icon(iconName, "ic ic-lg")}</div>
    <h3>${esc(title)}</h3>
    <p>${esc(body)}</p>
    ${btns ? `<div class="empty-state-actions">${btns}</div>` : ""}
  </div>`;
}

document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-empty-action]");
  if (!btn) return;
  const prompt = btn.dataset.emptyPrompt;
  const view = btn.dataset.emptyAction;
  if (prompt) { sendPromptSafe(prompt); return; }
  if (view) switchTab(view);
});

/* ================================================================
   ASSESSMENT (landing view)
   ================================================================ */

let assessmentSnapshot = null;

async function loadAssessment() {
  const box = $("#assessmentBody");
  if (!box || !sessionId) return;
  if (assessmentSnapshot && assessmentSnapshot.__for !== sessionId) box.innerHTML = loadingSkeleton(3);
  try {
    assessmentSnapshot = await api(`/api/projects/${sessionId}/assessment`);
    assessmentSnapshot.__for = sessionId;
    renderAssessment(assessmentSnapshot);
    renderChatContext(assessmentSnapshot);
  } catch (err) {
    box.innerHTML = emptyState("alert", "Could not load the assessment",
      `The assessment snapshot could not be fetched (${apiErrorText(err)}). The analysis itself is `
      + `unaffected — this is a display problem. Retry, or open another section.`,
      [{ label: "Retry", primary: true, view: "assessment" }]);
  }
}

function renderAssessment(snap) {
  const box = $("#assessmentBody");
  if (!box) return;

  if (!snap.target.loaded) {
    box.innerHTML = emptyState("target", "No target loaded",
      "An assessment starts from an executable. Upload a binary or point ReTrace at a local path — "
      + "offline static triage runs immediately and needs no LLM and no MCP server.",
      [{ label: "Load a target", primary: true, view: "projects" },
       { label: "How ReTrace works", view: "howto" }]);
    return;
  }

  box.innerHTML = [
    heroHtml(snap),
    nextActionsHtml(snap),
    phaseHtml(snap),
    scopeLimitsHtml(snap.scope_limits),
    `<div class="assess-split">${findingsBreakdownHtml(snap)}${attackSurfaceHtml(snap)}</div>`,
    targetDetailHtml(snap),
    activityHtml(snap),
  ].join("");
}

/* ---------- hero ---------- */

function heroHtml(snap) {
  const t = snap.target || {};
  const r = snap.risk || {};
  const c = snap.counts || {};
  const risk = RISK_COPY[r.band] || RISK_COPY.UNKNOWN;

  const facts = [
    t.format && t.format !== "non-PE" ? `${esc(t.format)}` : (t.format ? "Non-PE" : null),
    t.arch && t.arch !== "?" ? esc(t.arch) : null,
    t.size ? esc(fmtBytes(t.size)) : null,
    t.entropy != null ? `entropy ${esc(t.entropy)}` : null,
    t.import_count ? `${t.import_count} imports` : null,
  ].filter(Boolean).join(" · ");

  const confirmed = (c.status || {}).confirmed || 0;
  const vulnTotal = c.vulnerabilities || 0;
  const name = t.name || t.file || "target";

  return `<section class="assess-hero tone-${risk.tone}">
    <div class="hero-main">
      <span class="hero-eyebrow">Assessment</span>
      <h1 class="hero-target">${esc(name)}</h1>
      ${t.file && t.file !== name ? `<div class="hero-stored">Stored as <span class="mono">${esc(t.file)}</span></div>` : ""}
      <div class="hero-facts">${facts || "Profile not available"}</div>
      <div class="hero-hashes">${copyChip(t.sha256, "SHA-256")}${copyChip(t.md5, "MD5")}</div>
    </div>
    <div class="hero-tiles">
      ${tileHtml("Confirmed risk", `<span class="risk-band tone-${risk.tone}">${esc(risk.label)}</span>`,
                 r.basis || "", potentialFoot(r))}
      ${tileHtml("Vulnerabilities", `${confirmed} <span class="tile-of">of ${vulnTotal}</span>`,
                 "Confirmed out of all recorded vulnerabilities. Hardening gaps and informational "
                 + "signals are counted separately.",
                 // The engine view's own count (`report_view`), the same the report prints.
                 vulnTotal ? "confirmed" : "none recorded")}
      ${tileHtml("Attack surface", num(snap.attack_surface.signal_count),
                 "Dangerous sinks plus untrusted input sources, mapped from the import table. Attack "
                 + "surface is where to look, not a count of defects.",
                 `${snap.attack_surface.sinks.length} sink classes · ${(snap.attack_surface.sources || []).length} input sources`)}
      ${readinessTileHtml(snap.readiness)}
      ${callSitesRowHtml(snap.call_sites)}
    </div>
  </section>`;
}

/* The call-site ledger in one line under the tiles (batch 22): how many call sites, how many wait
   for a runtime check, how many are settled. One click opens the Call-site outcomes tab. */
function callSitesRowHtml(cs) {
  if (!cs || typeof cs !== "object" || !Number(cs.total)) return "";
  const by = cs.by_outcome || {};
  const n = (k) => Number(by[k]) || 0;
  const queue = Number(cs.runtime_queue) || 0;
  const settled = n("confirmed") + n("refuted") + n("not_applicable");
  const parts = [
    `<span class="hero-cs-v mono">${esc(String(Number(cs.total)))}</span> call sites and leads`,
    queue ? `<span class="hero-cs-gate"><span class="mono">${queue}</span> waiting for a runtime check</span>` : "none waiting for a runtime check",
    `<span class="mono">${n("open")}</span> open`,
    n("blocked") ? `<span class="mono">${n("blocked")}</span> blocked` : "",
    `<span class="mono">${settled}</span> settled`,
  ].filter(Boolean);
  return `<button class="hero-cs" type="button" data-ledger-open title="Open the call-site outcomes: the runtime queue, then every call site with its outcome">
    <span class="tile-k">Call sites</span><span class="hero-cs-line">${parts.join(" · ")}</span>${icon("arrow-right")}</button>`;
}

/* The readiness tile (W3-4): the same blocking count the Reports view and the report preview
   show, from the same list. One click opens the list. */
function readinessTileHtml(rd) {
  const tip = "Findings that should be settled before the report goes to the client. "
    + "Computed from the report itself; open the Reports view for the list.";
  let value, foot;
  if (!rd) {
    value = "—"; foot = "Not computed";
  } else if (rd.state === "empty") {
    value = "—"; foot = "No findings recorded";
  } else if (rd.counts.blocking) {
    value = `<span class="ready-n">${esc(String(rd.counts.blocking))}</span> <span class="tile-of">blocking</span>`;
    foot = readinessKinds(rd.counts.by_kind, rd) || "Open the list";
  } else {
    value = `<span class="ready-ok">Ready</span>`;
    foot = rd.counts.advisory ? `${rd.counts.advisory} advisory` : "Nothing blocks delivery";
  }
  return `<button class="hero-tile hero-tile-go" type="button" data-action-view="reports" title="${esc(tip)}">
    <span class="tile-k">Ready to deliver?</span>
    <span class="tile-v">${value}</span>
    <span class="tile-foot">${esc(foot)}</span>
  </button>`;
}

/* The risk tile shows the CONFIRMED band, as the report does; the band if every open lead
   were confirmed is a second, labelled value beside it, never the headline. */
function potentialFoot(r) {
  const pot = r.potential_band;
  if (!pot || pot === "NONE" || pot === "UNKNOWN" || pot === "NOT_ASSESSED" || pot === r.band) {
    return r.confirmed ? "Evidence-backed" : "Nothing confirmed yet";
  }
  const label = (RISK_COPY[pot] || RISK_COPY.UNKNOWN).label;
  return `If open leads are confirmed: ${label}`;
}

function tileHtml(label, value, tooltip, foot) {
  return `<div class="hero-tile"${tooltip ? ` title="${esc(tooltip)}"` : ""}>
    <span class="tile-k">${esc(label)}</span>
    <span class="tile-v">${value}</span>
    <span class="tile-foot">${esc(foot || "")}</span>
  </div>`;
}

/* ---------- recommended next actions ---------- */

function nextActionsHtml(snap) {
  const actions = snap.next_actions || [];
  if (!actions.length) {
    return `<section class="assess-card">
      <h2 class="assess-h">Recommended next actions</h2>
      <p class="assess-sub">Nothing outstanding: every candidate has evidence, and the report has
      been generated. Continue manually, or start a new assessment of another version.</p>
    </section>`;
  }
  const rows = actions.map(a => `
    <button class="next-action prio-${esc(a.priority)}" type="button"
            data-action-view="${esc(a.view || "")}"
            ${a.prompt ? `data-action-prompt="${esc(a.prompt)}"` : ""}>
      <span class="na-prio">${esc(PRIORITY_COPY[a.priority] || a.priority)}</span>
      <span class="na-body">
        <strong>${esc(a.title)}</strong>
        <span>${esc(a.detail)}</span>
      </span>
      <span class="na-go">${icon("arrow-right")}</span>
    </button>`).join("");
  return `<section class="assess-card">
    <h2 class="assess-h">Recommended next actions</h2>
    <p class="assess-sub">Derived from this project's actual state — each one is shown because a
    real count triggered it, never as a generic suggestion.</p>
    <div class="next-actions">${rows}</div>
  </section>`;
}

document.addEventListener("click", (e) => {
  if (e.target.closest("[data-ledger-open]")) {
    switchTab("findings");
    if (typeof showFindingsTab === "function") showFindingsTab("ledger", true);
    return;
  }
  const btn = e.target.closest("[data-action-view]");
  if (!btn) return;
  const prompt = btn.dataset.actionPrompt;
  if (prompt) { switchTab("chat"); sendPromptSafe(prompt); return; }
  if (btn.dataset.actionView) switchTab(btn.dataset.actionView);
});

/* ---------- assessment phases ---------- */

function phaseHtml(snap) {
  const wf = snap.workflow || {};
  const phases = wf.phases || [];
  if (!phases.length) return "";
  const steps = phases.map((p, i) => {
    const active = p.key === wf.phase;
    const cls = p.done ? "done" : (active ? "active" : "todo");
    const mark = p.done ? icon("check", "ic") : i + 1;
    return `<li class="phase-step ${cls}">
      <span class="ps-mark" aria-hidden="true">${mark}</span>
      <span class="ps-title">${esc(p.title)}</span>
      <span class="ps-state">${p.done ? "complete" : (active ? "in progress" : "pending")}</span>
    </li>`;
  }).join("");
  return `<section class="assess-card">
    <div class="assess-head">
      <div>
        <h2 class="assess-h">Assessment phase</h2>
        <p class="assess-sub">Completion is judged deterministically from project state, not by the
        model. The workflow guides — it never blocks manual investigation.</p>
      </div>
      ${wf.pinned ? `<span class="pin-badge" title="A phase is pinned manually">pinned</span>` : ""}
    </div>
    <ol class="phase-rail">${steps}</ol>
    <div class="phase-now">
      <strong>${esc(wf.title || "")}</strong>
      <span>${esc(wf.objective || "")}</span>
      ${(wf.next_steps || []).length
        ? `<ul class="phase-next">${wf.next_steps.map(n => `<li>${esc(n)}</li>`).join("")}</ul>` : ""}
    </div>
  </section>`;
}

/* ---------- scope limits ---------- */
/* What the report states this assessment did not cover (`assessment.scope_limits`, the same
   coverage the executive summary and Appendix C print): enabled servers that were not
   available, team roles not run or paused, run records missing, and the checks that needed the
   operator's approval and did not run, counted once per tool and arguments. Every name and
   reason is escaped: server and tool names come from the configuration and the agent's calls,
   reasons from the MCP host. The analyst's view may say what to do; the report never does. */
const SCOPE_OUTCOMES = [
  ["denied", "denied"], ["unanswered", "unanswered"], ["after_denials", "not asked again"],
  ["changed_after_approval", "changed after approval"], ["static_mode", "static mode"],
];

function scopeCount(n, one, many) {
  const k = Number(n) || 0;
  return `${k} ${k === 1 ? one : many}`;
}

function scopeStates(states) {
  return Object.entries(states || {}).map(([st, n]) => `${st} in ${Number(n) || 0}`).join(", ");
}

function scopeServerRows(cov) {
  const rows = [];
  for (const s of cov.single_servers_not_connected || []) {
    rows.push({ server: s.server, where: "Single-agent runs", n: s.not_connected, of: s.runs,
                states: s.states, reasons: s.reasons });
  }
  for (const s of cov.servers_not_connected || []) {
    rows.push({ server: s.server, where: `Role ${s.role || "?"}`, n: s.not_connected,
                of: s.delegations, states: s.states, reasons: s.reasons });
  }
  return rows;
}

/* What the analyst can do about the limits on record, one clause per kind of limit; "" when
   nothing can be done from ReTrace (a static coverage limit of the analyzers, run records that
   predate the record). Never in the report: the report states the limit only. */
function scopeAdvice(sl, cov) {
  const out = [];
  if ((cov.roles_not_run || []).length) out.push("delegate the roles that did not run");
  if ((cov.roles_run || []).some(r => r.paused)) out.push("answer the pending requests so the paused roles finish");
  if (scopeServerRows(cov).length) out.push("start or repair the servers listed below, then rerun the analysis");
  const gated = sl.approvals_not_run || [];
  const asked = ["denied", "unanswered", "after_denials", "changed_after_approval"];
  if (gated.some(r => asked.some(k => Number(r[k])))) {
    out.push("rerun the checks and approve them where the rules of engagement allow");
  }
  if (gated.some(r => Number(r.static_mode))) {
    out.push("leave static mode only if the rules of engagement allow running the target");
  }
  return out.length ? ` To widen the coverage before delivery: ${out.join("; ")}.` : "";
}

function scopeLimitsHtml(sl) {
  if (!sl) return "";
  const disabled = (sl.servers_disabled || []).map(String);
  const disabledNote = disabled.length
    ? `<p class="assess-note scope-info">For information, not a limit stated to the client:
        disabled for single-agent runs by the operator or the platform:
        <span class="mono">${esc(disabled.join(", "))}</span>.</p>` : "";
  if (sl.limited === null || sl.limited === undefined) {
    return `<section class="assess-card scope-card" aria-labelledby="scopeH">
      <h2 class="assess-h" id="scopeH">Scope limits</h2>
      <p class="scope-unknown" role="status">Scope limits could not be read (${esc(sl.summary || "unknown")}).
        Read Appendix C of the report before delivery.</p>
    </section>`;
  }
  if (!sl.limited) {
    return `<section class="assess-card scope-card scope-none" aria-labelledby="scopeH">
      <p class="scope-line"><strong id="scopeH">Scope limits</strong>
        <span>No scope limits recorded.</span></p>${disabledNote}
    </section>`;
  }
  const cov = sl.analysis_coverage || {};
  const advice = scopeAdvice(sl, cov);
  const parts = [];
  const statics = sl.static_coverage || [];
  if (statics.length) {
    parts.push(`<h3 class="assess-h3">Static coverage (analyzers)</h3>
      <ul class="scope-list">${statics.map(x => `<li>${esc(x)}</li>`).join("")}</ul>`);
  }
  const roles = [];
  for (const r of cov.roles_not_run || []) {
    const servers = (r.servers || []).map(String);
    roles.push(`<li><span class="scope-tag">not run</span><span class="mono">${esc(r.role)}</span>`
      + (servers.length ? ` <span class="scope-faint">uses ${esc(servers.join(", "))}</span>` : "")
      + `</li>`);
  }
  for (const r of cov.roles_run || []) {
    if (r.paused) {
      roles.push(`<li><span class="scope-tag">paused</span><span class="mono">${esc(r.role)}</span>
        <span class="scope-faint">waiting for an operator action</span></li>`);
    }
  }
  if (roles.length) {
    parts.push(`<h3 class="assess-h3">Team roles</h3><ul class="scope-list">${roles.join("")}</ul>`
      + (cov.reports_trimmed ? `<p class="assess-note">Only the most recent role reports are kept:
          a role listed as not run may have run before the oldest one.</p>` : ""));
  }
  const servers = scopeServerRows(cov);
  if (servers.length) {
    parts.push(`<h3 class="assess-h3">Servers not available</h3>
      <div class="tbl-wrap"><table class="data-tbl scope-tbl">
        <thead><tr><th scope="col">Server</th><th scope="col">Where</th>
          <th scope="col" class="num">Not available</th><th scope="col">States</th>
          <th scope="col">Reported reason</th></tr></thead>
        <tbody>${servers.map(r => `<tr>
          <td class="mono">${esc(r.server)}</td><td>${esc(r.where)}</td>
          <td class="num mono">${esc(`${Number(r.n) || 0} of ${scopeCount(r.of, "run", "runs")}`)}</td>
          <td>${esc(scopeStates(r.states))}</td>
          <td class="scope-reason">${esc((r.reasons || []).join("; ") || "—")}</td>
        </tr>`).join("")}</tbody>
      </table></div>`);
  }
  if (sl.availability_unrecorded) {
    parts.push(`<p class="assess-note">Tool availability was not recorded for some analysis runs
      (made before ReTrace recorded it): which tools they had is not known.</p>`);
  }
  const gated = sl.approvals_not_run || [];
  if (gated.length) {
    parts.push(`<h3 class="assess-h3">Checks that needed approval and did not run</h3>
      <div class="tbl-wrap"><table class="data-tbl scope-tbl">
        <thead><tr><th scope="col">Tool</th><th scope="col">Kind</th>
          <th scope="col" class="num">Checks</th><th scope="col">Last outcome</th></tr></thead>
        <tbody>${gated.map(r => {
          const runtime = !!r.runs_target;
          const outcomes = SCOPE_OUTCOMES.filter(([k]) => Number(r[k]))
            .map(([k, w]) => `${Number(r[k])} ${w}`).join(" · ");
          return `<tr>
            <td class="mono">${esc(r.tool)}</td>
            <td>${runtime ? "Runtime check" : "Action"}</td>
            <td class="num mono">${esc(String(Number(r.checks) || 0))}</td>
            <td>${esc(outcomes || "—")}</td>
          </tr>`;
        }).join("")}</tbody>
      </table></div>
      <p class="assess-note">Counted once per tool and arguments, by the last attempt; a check that
      ran later is not counted.</p>`);
  }
  return `<section class="assess-card scope-card is-limited" aria-labelledby="scopeH">
    <div class="assess-head">
      <div>
        <h2 class="assess-h" id="scopeH">Scope limits</h2>
        <p class="assess-sub">What the report states this assessment did not cover, in the
        executive summary and Appendix C.${advice}</p>
      </div>
      <button class="btn-sm" type="button" data-action-view="reports">Reports${icon("arrow-right")}</button>
    </div>
    ${sl.summary ? `<p class="scope-summary">${esc(sl.summary)}</p>` : ""}
    ${parts.join("")}
    ${disabledNote}
  </section>`;
}

/* ---------- findings breakdown ---------- */

function findingsBreakdownHtml(snap) {
  const c = snap.counts || {};
  const sevs = c.severity || {};
  const total = Object.values(sevs).reduce((a, b) => a + b, 0);

  const bars = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map(band => {
    const n = sevs[band] || 0;
    const w = total ? Math.round((n / total) * 100) : 0;
    return `<div class="sev-row ${n ? "" : "zero"}">
      <span class="sev-k sev-${band}">${titleCase(band)}</span>
      <span class="sev-bar"><span class="sev-fill sev-${band}" data-w="${w}"></span></span>
      <span class="sev-n">${n}</span>
    </div>`;
  }).join("");

  /* Analyzer results waiting for review (`session.leads`): under LLM-first the static pass
     writes leads, not findings, so an empty findings list is not "nothing found". */
  const leads = c.leads || 0;
  const kinds = [
    ...(leads ? [["Leads awaiting review", leads, "Static-analysis results waiting to be reviewed. A lead is where to look, not a finding.", "findings"]] : []),
    ["Vulnerabilities", c.vulnerabilities || 0, "Actual or strongly supported weaknesses.", "findings"],
    ["Hardening weaknesses", c.hardening || 0, "Missing exploit mitigations. Not defects on their own — they make a defect worse.", "posture"],
    ["Informational", c.informational || 0, "Attack-surface signals and observations. Context, not findings.", "posture"],
    ["Rejected", c.rejected || 0, "Investigated and ruled out.", "findings"],
  ].map(([label, n, why, view]) => `
    <button class="kind-row" type="button" data-action-view="${view}" title="${esc(why)}">
      <span class="kind-n">${n}</span>
      <span class="kind-l">${esc(label)}</span>
    </button>`).join("");

  if (!total && !(c.hardening || c.informational) && leads) {
    return `<section class="assess-card">
      <h2 class="assess-h">Findings</h2>
      ${emptyState("flag", `${leads} lead${leads === 1 ? "" : "s"} awaiting review`,
        `No finding is recorded yet, but static analysis left ${leads} lead${leads === 1 ? "" : "s"} `
        + "to review. A lead is where to look, not a finding: open the Findings view to review "
        + `${leads === 1 ? "it" : "them"}, or ask the agent to.`,
        [{ label: "Open findings", primary: true, view: "findings" },
         { label: "Review attack surface", view: "posture" }])}
    </section>`;
  }

  if (!total && !(c.hardening || c.informational)) {
    const done = (snap.coverage || {}).static_done;
    return `<section class="assess-card">
      <h2 class="assess-h">Findings</h2>
      ${emptyState("flag", "No findings yet",
        (done ? "Static triage recorded nothing to report for this target, and no lead waits for "
               + "review. Run a vulnerability audit or trace the attack surface to start hunting."
              : "The offline static pass has not completed for this target yet. Run a "
               + "vulnerability audit or trace the attack surface to start hunting."),
        [{ label: "Open playbooks", primary: true, view: "playbooks" },
         { label: "Review attack surface", view: "posture" }])}
    </section>`;
  }

  return `<section class="assess-card">
    <h2 class="assess-h">Findings</h2>
    <p class="assess-sub">Severity distribution covers vulnerabilities only. The three classes below
    are kept apart on purpose.</p>
    <div class="sev-chart">${bars}</div>
    <div class="kind-grid">${kinds}</div>
  </section>`;
}

/* ---------- attack surface ---------- */

function attackSurfaceHtml(snap) {
  const s = snap.attack_surface || {};
  if (!s.available) {
    return `<section class="assess-card">
      <h2 class="assess-h">Attack surface</h2>
      ${emptyState("⊞", "Attack surface not mapped",
        "The import table has not been classified into dangerous sinks and untrusted input sources "
        + "yet. It is produced by the offline static pass and needs no LLM.", [])}
    </section>`;
  }

  const sinks = (s.sinks || []).slice(0, 7).map(r => `
    <li class="surf-row prio-${esc(r.priority)}" title="${esc(r.why || "")}">
      <span class="surf-prio" aria-label="${esc(r.priority)} review priority">${esc(r.priority)}</span>
      <span class="surf-label">${esc(r.label)}</span>
      <span class="sink-cwe">${esc(r.cwe || "")}</span>
      <span class="sink-pot sev-${esc(r.potential_severity)}" title="Worst case if this sink turns out to be reachable from untrusted input">${esc(r.potential_severity)} if reachable</span>
      <span class="surf-n">${r.count}</span>
    </li>`).join("");

  const groups = (s.source_groups || []).map(g => `
    <li class="src-group">
      <span class="src-origin">${esc(g.origin)}</span>
      <span class="src-syms mono">${esc(g.symbols.join(", "))}</span>
    </li>`).join("");

  return `<section class="assess-card">
    <div class="assess-head">
      <div>
        <h2 class="assess-h">Attack surface</h2>
        <p class="assess-sub">Dangerous sinks and the untrusted input that could reach them. Presence
        of a sink is not a vulnerability — a demonstrated source→sink path is.</p>
      </div>
      <button class="btn-sm" type="button" data-action-view="posture">Full posture${icon("arrow-right")}</button>
    </div>
    ${sinks ? `<h3 class="assess-h3">Dangerous sinks</h3><ul class="surf-list">${sinks}</ul>` : ""}
    ${groups
      ? `<h3 class="assess-h3">Untrusted input sources</h3><ul class="src-groups">${groups}</ul>`
      : `<p class="assess-note">No untrusted input source identified in the import table. Without a
         source, a dangerous sink is far less likely to be reachable by an attacker.</p>`}
  </section>`;
}

/* ---------- target detail ---------- */

function targetDetailHtml(snap) {
  const t = snap.target || {};
  const cov = snap.coverage || {};
  const sections = (t.sections || []);
  const rows = [
    ["Application", t.name || t.file],
    ["Stored as", t.file && t.file !== (t.name || t.file) ? t.file : null, true],
    ["Path", t.path, true],
    ["Format", t.format],
    ["Architecture", t.arch && t.arch !== "?" ? t.arch : null],
    ["Size", t.size ? fmtBytes(t.size) : null],
    ["Overall entropy", t.entropy != null ? String(t.entropy) : null],
    ["Imported symbols", t.import_count ? String(t.import_count) : null],
    ["SHA-256", t.sha256, true],
    ["MD5", t.md5, true],
  ].filter(r => r[1]);

  const sectionRows = sections.length ? `
    <h3 class="assess-h3">Sections</h3>
    <div class="tbl-wrap"><table class="data-tbl">
      <thead><tr><th scope="col">Name</th>
        <th scope="col" title="Shannon entropy of the section bytes; ≥ 7.2 suggests compression or packing">Entropy</th>
        <th scope="col">Virtual size</th><th scope="col">Raw size</th></tr></thead>
      <tbody>${sections.map(x => `<tr>
        <td class="mono">${esc(x.name || "")}</td>
        <td class="mono${x.entropy >= 7.2 ? " warn-cell" : ""}">${esc(String(x.entropy ?? "—"))}</td>
        <td class="mono">${x.vsize != null ? esc(fmtBytes(x.vsize)) : "—"}</td>
        <td class="mono">${x.rawsize != null ? esc(fmtBytes(x.rawsize)) : "—"}</td>
      </tr>`).join("")}</tbody>
    </table></div>` : "";

  return `<section class="assess-card">
    <h2 class="assess-h">Target profile</h2>
    <dl class="kv-grid">${rows.map(r =>
      `<dt>${esc(r[0])}</dt><dd class="${r[2] ? "mono wrap" : ""}">${esc(r[1])}</dd>`).join("")}</dl>
    ${sectionRows}
    <div class="coverage-strip">
      ${covChip("Evidence-backed", pct(cov.evidence_backed_pct), `${num(cov.evidence_backed)} of ${num(cov.findings_total)} findings carry evidence`)}
      ${covChip("Confirmed", pct(cov.confirmed_pct), `${num(cov.confirmed)} findings reached CONFIRMED`)}
      ${covChip("Dynamically confirmed", pct(cov.dynamically_confirmed_pct), `${num(cov.dynamically_confirmed)} findings observed at runtime`)}
      ${covChip("Evidence items", num(cov.evidence_items), "Stored evidence records")}
      ${covChip("Tool calls", num(cov.tool_calls), "Recorded MCP/meta tool executions")}
    </div>
  </section>`;
}

function covChip(label, value, tooltip) {
  return `<div class="cov-chip" title="${esc(tooltip)}">
    <span class="cov-v">${esc(value)}</span><span class="cov-k">${esc(label)}</span></div>`;
}

/* ---------- activity ---------- */
/* A call a rule stopped before anyone was asked: a static project's refusal, the denial limit. */
function refusedLabel(code) {
  return code === "static_mode" ? "refused: static mode"
    : code === "denial_limit" ? "refused: denied 3 times" : "refused";
}


function activityHtml(snap) {
  const rows = snap.activity || [];
  if (!rows.length) {
    return `<section class="assess-card">
      <h2 class="assess-h">Recent activity</h2>
      <p class="assess-note">No tool has run yet in this project. The offline static pass does not
      appear here — it is not an MCP tool call.</p>
    </section>`;
  }
  return `<section class="assess-card">
    <div class="assess-head">
      <div><h2 class="assess-h">Recent activity</h2></div>
      <button class="btn-sm" type="button" data-action-view="toollog">Full tool log${icon("arrow-right")}</button>
    </div>
    <ul class="activity-list">${rows.map(r => `
      <li class="act-row ${r.ok ? "" : "err"}">
        <span class="act-dot" aria-hidden="true"></span>
        <span class="act-tool mono">${esc(r.tool || "")}</span>
        ${r.refused ? `<span class="act-tag deny">${esc(refusedLabel(r.refused))}</span>`
          : r.approved === false ? `<span class="act-tag deny">denied</span>`
          : r.approved === true ? `<span class="act-tag ok">approved</span>` : ""}
        <span class="act-prev">${esc(r.preview || "")}</span>
      </li>`).join("")}</ul>
  </section>`;
}

/* ================================================================
   SECURITY POSTURE
   ================================================================ */

async function loadPosture() {
  const box = $("#postureBody");
  if (!box || !sessionId) return;
  box.innerHTML = loadingSkeleton(3);
  try {
    const [snap, proj] = await Promise.all([
      api(`/api/projects/${sessionId}/assessment`),
      api(`/api/projects/${sessionId}`),
    ]);
    renderPosture(snap, proj.findings || []);
  } catch (err) {
    box.innerHTML = emptyState("alert", "Could not load the security posture", apiErrorText(err), []);
  }
}

function renderPosture(snap, findings) {
  const box = $("#postureBody");
  if (!box) return;
  if (!snap.target.loaded) {
    box.innerHTML = emptyState("posture", "No target loaded",
      "Mitigation analysis runs on the binary itself. Load a target to see its hardening profile.",
      [{ label: "Load a target", primary: true, view: "projects" }]);
    return;
  }

  const hardening = findings.filter(f => (f.vuln_type || "").toLowerCase() === "hardening");
  const informational = findings.filter(f => {
    if ((f.vuln_type || "").toLowerCase() === "hardening") return false;
    const st = (f.status || "").toLowerCase();
    if (st === "indicator" || st === "observation") return true;
    const b = f.evidence_bundle;
    return !!(b && b.isolated_only);
  });

  box.innerHTML = [
    postureLegendHtml(),
    hardeningHtml(hardening, snap),
    surfaceDetailHtml(snap),
    informationalHtml(informational),
  ].join("");
}

function postureLegendHtml() {
  return `<section class="assess-card legend-card">
    <div class="legend-grid">
      <div class="legend-item tone-crit">
        <strong>Vulnerabilities</strong>
        <span>Actual or strongly supported weaknesses. These drive the risk band and the report's
        headline numbers.</span>
        <button class="btn-sm" type="button" data-action-view="findings">Open findings${icon("arrow-right")}</button>
      </div>
      <div class="legend-item tone-high">
        <strong>Security weaknesses</strong>
        <span>Missing exploit mitigations. Not exploitable on their own; they decide how bad an
        actual defect turns out to be.</span>
      </div>
      <div class="legend-item tone-info">
        <strong>Informational signals</strong>
        <span>Interesting characteristics and attack-surface observations. Context for the analyst,
        never counted as defects.</span>
      </div>
    </div>
  </section>`;
}

function hardeningHtml(hardening, snap) {
  const mitig = (snap.target || {}).mitigations || [];
  if (!hardening.length && !mitig.length) {
    return `<section class="assess-card">
      <h2 class="assess-h">Exploit mitigations</h2>
      ${emptyState("posture", "No mitigation audit available",
        "The hardening audit runs as part of static triage. It supports PE and ELF binaries; for "
        + "other formats no mitigation data can be produced.", [])}
    </section>`;
  }

  const enabled = mitig.filter(m => m.present);
  const missing = mitig.filter(m => !m.present);
  const card = (m, on) => `<li class="mitig ${on ? "on" : "off"}">
    <span class="mitig-state">${icon(on ? "check" : "x", "ic")}</span>
    <span class="mitig-body">
      <strong>${esc(m.label || m.name || "")}</strong>
      <span>${esc(m.detail || "")}</span>
    </span>
    <span class="mitig-tag">${on ? "enabled" : "not enabled"}</span>
  </li>`;

  const fromFindings = hardening.map(f => `<li class="mitig off">
    <span class="mitig-state">${icon("x", "ic")}</span>
    <span class="mitig-body">
      <strong>${esc(f.title || "")}</strong>
      <span>${esc(f.description || "")}</span>
      ${f.recommendation ? `<span class="mitig-fix"><em>Fix:</em> ${esc(f.recommendation)}</span>` : ""}
    </span>
    <span class="mitig-tag sev-${esc((f.severity || "INFO").toUpperCase())}">${esc(f.cwe || f.severity || "")}</span>
  </li>`).join("");

  return `<section class="assess-card">
    <h2 class="assess-h">Exploit mitigations</h2>
    <p class="assess-sub">What the compiler and linker turned on. A gap here is an amplifier: it
    does not create a vulnerability, it removes a barrier in front of one.</p>
    ${mitig.length ? `<div class="mitig-split">
      <div><h3 class="assess-h3">Enabled (${enabled.length})</h3>
        <ul class="mitig-list">${enabled.map(m => card(m, true)).join("") || `<li class="mitig-none">None detected.</li>`}</ul></div>
      <div><h3 class="assess-h3">Not enabled (${missing.length})</h3>
        <ul class="mitig-list">${missing.map(m => card(m, false)).join("") || `<li class="mitig-none">None missing.</li>`}</ul></div>
    </div>` : ""}
    ${fromFindings ? `<h3 class="assess-h3">Recorded hardening weaknesses</h3>
      <ul class="mitig-list">${fromFindings}</ul>` : ""}
  </section>`;
}

function surfaceDetailHtml(snap) {
  const s = snap.attack_surface || {};
  if (!s.available) return "";

  const cards = (s.sinks || []).map(r => `
    <article class="surf-card prio-${esc(r.priority)}">
      <header>
        <h3>${esc(r.label)}</h3>
        <span class="sink-pot sev-${esc(r.potential_severity)}" title="Worst case if this sink is reachable from untrusted input">${esc(r.potential_severity)} if reachable</span>
      </header>
      <p>${esc(r.why || "")}</p>
      <div class="surf-card-meta">
        <span class="sink-cwe">${esc(r.cwe || "")}</span>
        <span class="surf-n">${r.count} imported</span>
      </div>
      <div class="api-chips">${r.apis.map(a =>
        `<button class="api-chip" type="button" data-api="${esc(a)}" title="Search the assessment for ${esc(a)}">${esc(a)}</button>`).join("")}</div>
    </article>`).join("");

  return `<section class="assess-card">
    <h2 class="assess-h">Attack surface detail</h2>
    <p class="assess-sub">Each sink class is the operation an attacker-controlled value could break,
    with the CWE it maps to. Click an API to search the whole assessment for it.</p>
    <div class="surf-cards">${cards}</div>
    ${(s.sources || []).length ? `<h3 class="assess-h3">Untrusted input sources</h3>
      <p class="assess-sub">Where data an attacker may control enters the program. A sink is only
      exploitable if one of these can reach it.</p>
      <div class="tbl-wrap"><table class="data-tbl">
        <thead><tr><th scope="col">Symbol</th><th scope="col">Origin of the data</th></tr></thead>
        <tbody>${s.sources.map(x =>
          `<tr><td class="mono">${esc(x.symbol)}</td><td>${esc(x.origin)}</td></tr>`).join("")}</tbody>
      </table></div>` : ""}
  </section>`;
}

function informationalHtml(rows) {
  if (!rows.length) return "";
  return `<section class="assess-card">
    <h2 class="assess-h">Informational signals</h2>
    <p class="assess-sub">Recorded for completeness. These are deliberately excluded from the risk
    band and the vulnerability counts.</p>
    <ul class="info-list">${rows.map(f => `<li class="info-row">
      <span class="info-tag">${esc(f.status || "INFO")}</span>
      <span class="info-body"><strong>${esc(f.title || "")}</strong>
        <span>${esc(f.description || "")}</span></span>
    </li>`).join("")}</ul>
  </section>`;
}

/* API chip → global search */
document.addEventListener("click", (e) => {
  const chip = e.target.closest("[data-api]");
  if (chip && typeof openPalette === "function") openPalette(chip.dataset.api);
});

/* ================================================================
   REPORT READINESS (W3-4)

   One list, from GET /api/projects/{id}/report/readiness (or the `readiness` the report route
   returns with the Markdown). The Overview tile, the Reports view and the report preview all
   render this, so they cannot show three different counts. Each finding row opens its case file
   in one click, scrolled to the part that answers its first reason.
   ================================================================ */

const READY_KIND = {
  not_examined: "Not examined",
  contested: "Contested", dispute: "Model proposal", unjudged: "Not judged",
  no_evidence: "No evidence", no_location: "No location",
  decided_over_engine: "Decided over the engine", unreviewed: "Not reviewed",
  capped: "Status lowered", no_confirmed: "Nothing confirmed",
  coverage_limit: "Coverage limit", scope_limit: "Scope limit", truncated: "Truncated output",
  hardening: "Hardening", runtime_pending: "Runtime check pending",
  model_settled: "Settled by the AI model only",
};
/* Blocking reasons in the order the headline names them. */
const READY_BLOCK_ORDER = ["not_examined", "runtime_pending", "contested", "dispute", "unjudged", "no_evidence", "no_location"];

/* The blocking reasons, counted ("1 not examined · 2 contested"). The counts by kind count the
   advisory items too, and a project-level kind (`not_examined`, `runtime_pending`) can be either:
   `runtime_pending` is advisory when no runtime tool can run the check. Given the readiness
   (`rd`), a project-level kind is named only when it blocks: from the list's project-level
   items, else from the counts (`not_examined` always blocks; any other project blocker is
   `runtime_pending`). `list`: the blocking project-level kinds as an array instead. */
function readinessKinds(byKind, rd, list) {
  const k = byKind || {};
  const projectKinds = ["not_examined", "runtime_pending"];
  let project = projectKinds.filter(x => k[x]);
  if (rd && Array.isArray(rd.blocking)) {
    project = [...new Set(rd.blocking.filter(i => i && !i.finding_id)
      .flatMap(i => (i.reasons || []).map(r => r && r.kind)).filter(Boolean))];
  } else if (rd && rd.counts && rd.counts.project_blocking != null) {
    const p = Number(rd.counts.project_blocking) || 0, ne = k.not_examined ? 1 : 0;
    project = [...(ne && p ? ["not_examined"] : []), ...(p - ne > 0 ? ["runtime_pending"] : [])];
  }
  if (list) return project;
  return READY_BLOCK_ORDER.filter(x => k[x] && (!projectKinds.includes(x) || project.includes(x)))
    .map(x => `${k[x]} ${(READY_KIND[x] || x).toLowerCase()}`).join(" · ");
}

/* What blocks delivery, in words: the blocked findings, and the assessment itself when a
   project-level blocker stands, named by its kind (`not_examined`: no code of the target was
   examined; `runtime_pending`: call sites still wait for a runtime check). The kinds come from
   the list's project-level items (no finding id), else from the counts by kind. `still` reads
   "still block" (the export confirmation). */
function readinessHeadline(rd, still) {
  if (!rd) return "";
  const why = {not_examined: "no code of the target was examined",
    runtime_pending: "high or critical call sites still wait for a runtime check"};
  const named = readinessKinds(rd.counts.by_kind, rd, true)
    .map(k => why[k] || (READY_KIND[k] || k).toLowerCase()).join("; ");
  const b = rd.counts.blocking, a = rd.counts.advisory;
  if (rd.state === "empty") return "No findings recorded.";
  const adv = a && !still ? ` · ${a} advisory` : "";
  if (!b) return `Nothing blocks delivery.${a ? ` ${a} advisory item${a === 1 ? "" : "s"}.` : ""}`;
  const p = Math.min(rd.counts.project_blocking || 0, b), f = b - p, s = still ? "still " : "";
  const fs = `${f} finding${f === 1 ? "" : "s"}`;
  if (p && f) return `The assessment itself${named ? ` (${named})` : ""} and ${fs} ${s}block delivery${adv}`;
  if (p) return `The assessment itself ${s}blocks delivery${named ? `: ${named}` : ""}${adv}`;
  return `${fs} ${s}block${f === 1 ? "s" : ""} delivery${adv}`;
}

/* The last readiness seen per project (Reports view, report preview, export), and, per project,
   the blockers the analyst already agreed to export in this page session ("finding id:reasons"). */
const _readyByProject = new Map();
const _readyConfirmed = new Map();
function rememberReadiness(pid, rd) { if (pid && rd) _readyByProject.set(pid, rd); }

/* One string per blocked finding and its blocking reasons: a finding that blocks for a new
   reason is a new blocker. null when the list carries no items (counts only). */
function readinessBlockers(r) {
  if (!Array.isArray(r.blocking)) return null;
  return r.blocking.map(i => `${i.finding_id || ""}:${(i.reasons || []).map(x => x.kind).sort().join(",")}`);
}

/* Exporting with blockers asks before the first export, and again whenever something blocks
   that the analyst has not agreed to ship: a blocker added since, or a new reason on one.
   Without blockers it never asks. The confirmation says what the client will read. */
function confirmExportWithBlockers(pid, rd) {
  const r = rd || _readyByProject.get(pid);
  if (!r || !r.counts || !r.counts.blocking) return true;
  const now = readinessBlockers(r);
  const agreed = _readyConfirmed.get(pid);
  if (now && agreed && now.every(x => agreed.has(x))) return true;
  const kinds = readinessKinds(r.counts.by_kind, r);
  const ok = window.confirm(readinessHeadline(r, true)
    + (kinds ? ` (${kinds})` : "") + ". The report prints them as they stand now, with their "
    + "current status. Export anyway?");
  if (ok && now) _readyConfirmed.set(pid, new Set([...(agreed || []), ...now]));
  return ok;
}

function readinessRowHtml(item, blocking) {
  const reasons = blocking ? item.reasons : item.advice;
  const extra = blocking ? (item.advice || []) : [];
  const key = item.open ? findingKey(item.open) : "";
  const where = [item.section ? `Report ${item.section}` : "", item.status || ""].filter(Boolean).join(" · ");
  const lines = reasons.map(r => `<li class="ready-reason ${blocking ? "block" : "adv"}">
      <span class="ready-kind">${esc(r.label || READY_KIND[r.kind] || r.kind)}</span>
      <span class="ready-msg">${esc(r.message)}</span></li>`).join("")
    + extra.map(r => `<li class="ready-reason adv">
      <span class="ready-kind">${esc(r.label || READY_KIND[r.kind] || r.kind)}</span>
      <span class="ready-msg">${esc(r.message)}</span></li>`).join("");
  if (!item.finding_id) {
    return `<li class="ready-row ready-project"><ul class="ready-reasons">${lines}</ul></li>`;
  }
  const sev = String(item.severity || "INFO").toUpperCase();
  const open = key
    ? `<button class="btn-sm ready-open" type="button" data-ready-open="${esc(key)}"
         data-ready-id="${esc(item.open.id || "")}" data-ready-focus="${esc(item.focus || "")}"
         aria-label="${esc(`Open the case file: ${localizeFindingText(item.title || "")}`)}">Open${icon("arrow-right")}</button>`
    : `<span class="ready-unlinked">Not linked to a stored finding</span>`;
  return `<li class="ready-row${blocking ? " is-block" : ""}">
    <span class="sev sev-${esc(sev)}">${esc(sev)}</span>
    <div class="ready-body">
      <div class="ready-title"><strong>${esc(localizeFindingText(item.title || ""))}</strong>
        ${where ? `<span class="ready-where mono">${esc(where)}</span>` : ""}</div>
      <ul class="ready-reasons">${lines}</ul>
    </div>
    ${open}
  </li>`;
}

/* The readiness block. `where`: "page" (the Reports view) or "modal" (the report preview). */
function readinessHtml(rd, where) {
  if (!rd) return "";
  const head = readinessHeadline(rd);
  const a = (rd.advisory || []).length;
  if (rd.state === "empty") {
    /* No finding, but a coverage or scope limit: the report does not call the result clean,
       and neither does this line; the advice says why. */
    const limited = (rd.advisory || []).some(i => (i.advice || []).some(r =>
      r.kind === "scope_limit" || r.kind === "coverage_limit"));
    const line = limited
      ? " The report will state that no vulnerability was confirmed and no lead remains open in what this assessment examined, and the limits of what it examined."
      : " The report will state that no vulnerability was confirmed and no lead remains open.";
    const list = a ? `<ul class="ready-list">${rd.advisory.map(i => readinessRowHtml(i, false)).join("")}</ul>` : "";
    return `<p class="ready-head ready-ok" role="status">${esc(head + line)}</p>${list}`;
  }
  const b = rd.counts.blocking;
  const block = b ? `<ul class="ready-list">${rd.blocking.map(i => readinessRowHtml(i, true)).join("")}</ul>` : "";
  const adv = a ? `<details class="ready-adv"${where === "page" && !b ? " open" : ""}>
      <summary>${icon("chevron-right")}${esc(`${a} advisory item${a === 1 ? "" : "s"}: worth a look, never blocking`)}</summary>
      <ul class="ready-list">${rd.advisory.map(i => readinessRowHtml(i, false)).join("")}</ul>
    </details>` : "";
  return `<p class="ready-head ${b ? "ready-block" : "ready-ok"}" role="status">${esc(head)}</p>
    ${b && rd.authority === "llm" ? `<p class="assess-note">Under LLM authority the report prints the
      AI model's status, with the engine's objection beside it where it disagrees.</p>` : ""}
    ${block}${adv}`;
}

/* One click from a readiness row to the finding's case file, scrolled to the part that answers
   the row's first reason. Works from the Reports view and from the report preview. */
document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-ready-open]");
  if (!btn) return;
  openFindingRef({ key: btn.dataset.readyOpen, id: btn.dataset.readyId }, btn.dataset.readyFocus || "");
});

/* ================================================================
   REPORTS & EXPORTS
   ================================================================ */

/* Re-read the Reports view when a finding changes while it is open (a decision in the case file
   on top of it, a finding the agent records): the readiness list must not go stale. `delay`
   coalesces a burst of finding events into one reload. */
let _readyRefresh = null;
function refreshReadinessViews(delay) {
  clearTimeout(_readyRefresh);
  _readyRefresh = setTimeout(() => {
    const view = $("#view-reports");
    if (view && view.classList.contains("active")) loadReports();
  }, delay || 0);
}

async function loadReports() {
  const box = $("#reportsBody");
  const pid = sessionId;
  if (!box || !pid) return;
  // A reload of the same project keeps the page in place; another project starts from a skeleton.
  if (box.dataset.pid !== pid) box.innerHTML = loadingSkeleton(3);
  box.dataset.pid = pid;
  try {
    /* The readiness list narrows the page when it fails; the failure is announced by api() and
       named on the page, never shown as "nothing blocks delivery". */
    const [snap, readyRes] = await Promise.all([
      api(`/api/projects/${pid}/assessment`),
      api(`/api/projects/${pid}/report/readiness`).catch(err => ({ __error: err })),
    ]);
    const ready = readyRes && !readyRes.__error ? readyRes : null;
    if (ready) rememberReadiness(pid, ready);
    // Another project was opened while this one loaded: its page is not this project's.
    if (sessionId !== pid) return;
    renderReports(snap, ready, readyRes && readyRes.__error);
  } catch (err) {
    if (sessionId !== pid) return;
    box.innerHTML = emptyState("alert", "Could not load the report centre", apiErrorText(err), []);
  }
}

function renderReports(snap, ready, readyError) {
  const box = $("#reportsBody");
  if (!box) return;
  if (!snap.target.loaded) {
    box.innerHTML = emptyState("reports", "Nothing to report yet",
      "A report is built from the findings of an assessment. Load a target and run an analysis "
      + "first.", [{ label: "Load a target", primary: true, view: "projects" }]);
    return;
  }

  const c = snap.counts || {};
  const cov = snap.coverage || {};
  const sevs = c.severity || {};

  const readyBody = readyError
    ? apiErrorHtml("Could not compute readiness. Exports still work. The report will include every "
        + "finding as recorded.", readyError)
    : readinessHtml(ready, "page");

  box.innerHTML = `
    <section class="assess-card">
      <h2 class="assess-h">Report scope</h2>
      <div class="report-scope">
        ${covChip("Target", snap.target.name || snap.target.file || "—", "The application this report covers")}
        ${covChip("Vulnerabilities", String(c.vulnerabilities || 0), "Findings classified as defects")}
        ${covChip("Hardening", String(c.hardening || 0), "Missing mitigations")}
        ${covChip("Confirmed", pct(cov.confirmed_pct), "Share of findings that reached CONFIRMED")}
        ${covChip("Evidence items", num(cov.evidence_items), "Stored evidence records referenced by the report")}
      </div>
      <div class="sev-inline">${["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map(b =>
        `<span class="sev-pill sev-${b}" title="${b} severity vulnerabilities">${b} ${sevs[b] || 0}</span>`).join("")}</div>
    </section>

    <section class="assess-card ready-card" aria-labelledby="readyH">
      <h2 class="assess-h" id="readyH">Ready to deliver?</h2>
      <p class="assess-sub">Computed from the report itself, so these are the counts the report
      prints. Exports stay available: you decide when the report goes to the client.</p>
      ${readyBody}
    </section>

    <section class="assess-card">
      <h2 class="assess-h">Generate</h2>
      <p class="assess-sub">One complete technical report: executive summary, methodology, scope,
      per-finding analysis with CWE/CVSS, conclusions and appendices. Fully deterministic — it does
      not need an LLM.</p>
      <div class="report-actions">
        <button class="solid-btn" id="rcPreview" type="button">Preview report</button>
        <button class="btn-sm" data-report-fmt="html" type="button">Export HTML</button>
        <button class="btn-sm" data-report-fmt="pdf" type="button">Export PDF</button>
        <button class="btn-sm" data-report-fmt="docx" type="button">Export DOCX</button>
        <button class="btn-sm" data-report-fmt="md" type="button">Export Markdown</button>
      </div>
    </section>

    <section class="assess-card">
      <h2 class="assess-h">Machine-readable exports</h2>
      <p class="assess-sub">For pipelines and other tools, generated from the same findings.</p>
      <div class="report-actions">
        <button class="btn-sm" id="rcSarif" type="button" title="SARIF 2.1.0 — consumable by GitHub code scanning and VS Code">SARIF 2.1.0</button>
        <button class="btn-sm" id="rcCdx" type="button" title="CycloneDX 1.5 SBOM of detected third-party components">CycloneDX SBOM</button>
        <button class="btn-sm" id="rcRaw" type="button" title="Everything ReTrace knows, as one self-contained Markdown document">Raw investigation (.md)</button>
        <button class="btn-sm" id="rcTemplate" type="button" title="Blank report with the same structure, for manual compilation">Blank template (.docx)</button>
      </div>
    </section>`;

  const prev = $("#rcPreview");
  if (prev) prev.onclick = () => generateReport();
  box.querySelectorAll("[data-report-fmt]").forEach(b => {
    b.onclick = () => exportReport(b.dataset.reportFmt, b);
  });
  const sarif = $("#rcSarif");
  if (sarif) sarif.onclick = () => exportGraphArtifact("sarif");
  const cdx = $("#rcCdx");
  if (cdx) cdx.onclick = () => exportGraphArtifact("cyclonedx");
  const raw = $("#rcRaw");
  if (raw) raw.onclick = () => exportRaw();
  const tpl = $("#rcTemplate");
  if (tpl) tpl.onclick = () => downloadApi("/api/report/template", "template_report.md");
}

/* Export a report in the requested format. Generates the Markdown first when needed, so the
   export always reflects the current findings rather than a stale preview. */
async function exportReport(fmt, btn) {
  const label = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "Generating…"; }
  try {
    const pid = sessionId;
    const r = await fetch(`/api/report/${pid}`, { method: "POST" });
    if (!r.ok) throw new Error(`report generation failed (HTTP ${r.status})`);
    const j = await r.json();
    const mdText = j.markdown || j.report || "";
    if (!mdText) throw new Error("the report came back empty");
    // The readiness of the report just generated: asked unless the analyst already agreed to
    // ship every blocker it lists.
    if (j.readiness) rememberReadiness(pid, j.readiness);
    if (!confirmExportWithBlockers(pid, j.readiness)) return;

    if (fmt === "md") {
      downloadText(mdText, `retrace-report-${sessionId}.md`, "text/markdown");
      return;
    }
    const ex = await fetch("/api/report/export", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ markdown: mdText, fmt, name: `retrace-report-${sessionId}` }),
    });
    if (!ex.ok) {
      const detail = await ex.json().catch(() => ({}));
      const env = detail && detail.error && typeof detail.error === "object" ? detail.error : {};
      throw new Error(env.message || detail.detail || `export failed (HTTP ${ex.status})`);
    }
    const blob = await ex.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = `retrace-report-${sessionId}.${fmt}`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  } catch (err) {
    if (btn) {
      btn.classList.add("btn-err");
      btn.textContent = String(err.message).slice(0, 60);
      setTimeout(() => { btn.classList.remove("btn-err"); btn.textContent = label; }, 4000);
      return;
    }
  } finally {
    if (btn && !btn.classList.contains("btn-err")) { btn.disabled = false; btn.textContent = label; }
    else if (btn) btn.disabled = false;
  }
}


/* ================================================================
   INVESTIGATION ASSISTANT — conversation context

   The assistant is not a general-purpose chatbot: the conversation belongs to one assessment.
   This strip says which one, so the operator never has to guess what "the target" refers to.
   ================================================================ */

function renderChatContext(snap) {
  const bar = $("#chatContext");
  if (!bar) return;
  if (!snap || !snap.target || !snap.target.loaded) {
    bar.hidden = false;
    bar.innerHTML = `<span class="cc-item cc-warn">
      <span class="cc-k">No target</span>
      <span class="cc-v">The assistant has no binary to reason about — load one first.</span></span>`;
    return;
  }
  const c = snap.counts || {};
  const cov = snap.coverage || {};
  const wf = snap.workflow || {};
  const item = (k, v, title) => `<span class="cc-item"${title ? ` title="${esc(title)}"` : ""}>
    <span class="cc-k">${esc(k)}</span><span class="cc-v">${esc(v)}</span></span>`;
  bar.hidden = false;
  bar.innerHTML =
    item("Target", snap.target.name || snap.target.file || "—", snap.target.path || "")
    + item("Phase", wf.title || "—", wf.objective || "")
    + item("Findings", `${c.vulnerabilities || 0} vuln · ${c.hardening || 0} hardening`,
           "Vulnerabilities and hardening weaknesses recorded on this project")
    + item("Evidence", String(cov.evidence_items ?? 0), "Stored evidence records")
    // The badge is now icon + label + value, so scraping its textContent
    // produced "Safety Autonomous" under a cell already headed "Safety".
    + item("Safety", document.querySelector("#safetyBadge b")?.textContent?.trim() || "—",
           "Which actions pause for your approval");
}
