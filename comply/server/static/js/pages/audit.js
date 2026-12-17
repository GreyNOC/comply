// Audit log explorer: filters, paginated hash-chained events, detail drawer, exports, and chain verification.

import { api, loadMeta } from "../api.js";
import { icon, logoMarkInk } from "../icons.js";
import {
  activityIconClass,
  auditDecisionBadge,
  avatar,
  emptyState,
  errorState,
  esc,
  eventMeta,
  fmtAuditTime,
  fmtDateTime,
  fmtNumber,
  loadingBlock,
  openAuditDetail,
  openModal,
  timeAgo,
  toast,
} from "../ui.js";

const DECISION_FILTERS = [
  { value: "all", label: "All" },
  { value: "allow", label: "Allowed" },
  { value: "deny", label: "Denied" },
  { value: "require_approval", label: "Approval" },
  { value: "system", label: "Other events" },
];

const RANGE_LABELS = {
  "24h": "Last 24 hours",
  "7d": "Last 7 days",
  "30d": "Last 30 days",
  all: "All time",
};

export async function render(container, ctx) {
  container.innerHTML = `<div class="page">${loadingBlock("Loading audit log…")}</div>`;

  const state = {
    decision: ctx.params.decision || "all",
    q: ctx.params.q || "",
    agent_id: ctx.params.agent_id || "",
    range: ctx.params.range || "7d",
    offset: 0,
    limit: 25,
  };
  if (!DECISION_FILTERS.some((f) => f.value === state.decision)) state.decision = "all";
  if (!RANGE_LABELS[state.range]) state.range = "7d";

  let meta = { agents: [] };
  try {
    meta = await loadMeta();
  } catch {
    meta = { agents: [] };
  }

  let chain = { valid: null, count: 0, head: "", broken_at: null, reason: null };
  let initial;
  try {
    const [chainData, auditData] = await Promise.all([
      api("/api/audit/verify"),
      api(`/api/audit?${buildParams(state, {}).toString()}`),
    ]);
    chain = chainData;
    initial = auditData;
  } catch (error) {
    if (!ctx.isCurrent()) return;
    container.innerHTML = `<div class="page">${errorState(error, { title: "Could not load the audit log" })}</div>`;
    return;
  }
  if (!ctx.isCurrent()) return;

  const agents = meta.agents || [];
  const agentOptions = agents
    .map((agent) => `<option value="${esc(agent.id)}">${esc(agent.name)}</option>`)
    .join("");

  container.innerHTML = `
    <div class="page">
      <div class="page-head">
        <div class="page-head-copy">
          <div class="page-eyebrow">Forensics</div>
          <h1 class="page-title">Audit log</h1>
          <p class="page-sub">Every identity, token exchange, policy decision, approval, and tool execution in one append-only, hash-chained record.</p>
        </div>
        <div class="page-actions">
          <span id="integrity-pill-slot"></span>
          <button class="btn btn-secondary" type="button" id="verify-chain-btn">${icon("shieldCheck", 15)}<span>Verify integrity</span></button>
        </div>
      </div>

      <section class="card audit-toolbar" aria-label="Audit filters">
        <div class="filter-row">
          <div class="segmented" id="audit-decision-filter" role="group" aria-label="Filter by decision">
            ${DECISION_FILTERS.map(
              (f) =>
                `<button class="seg-btn${state.decision === f.value ? " active" : ""}" type="button" data-decision="${f.value}">${f.label}</button>`
            ).join("")}
          </div>
          <button class="btn btn-ghost btn-sm" type="button" id="audit-reset">Reset</button>
          <span class="filter-spacer"></span>
          <a class="btn btn-secondary btn-sm" id="export-csv" href="#" download>${icon("download", 13)}<span>CSV</span></a>
          <a class="btn btn-secondary btn-sm" id="export-json" href="#" download>${icon("download", 13)}<span>JSON</span></a>
        </div>
        <div class="filter-row">
          <div class="search-box">
            ${icon("search", 16)}
            <input class="input" id="audit-search" type="search" placeholder="Search actor, action, resource, reason…" value="${esc(state.q)}" aria-label="Search audit events">
          </div>
          <select class="select select-inline" id="audit-agent" aria-label="Filter by agent">
            <option value="">All agents</option>
            ${agentOptions}
          </select>
          <select class="select select-inline" id="audit-range" aria-label="Time range">
            ${Object.entries(RANGE_LABELS)
              .map(([value, label]) => `<option value="${value}"${state.range === value ? " selected" : ""}>${label}</option>`)
              .join("")}
          </select>
        </div>
      </section>

      <section class="card audit-card">
        <div id="audit-table-region"></div>
        <div id="audit-pagination"></div>
      </section>
    </div>
  `;

  const pillSlot = container.querySelector("#integrity-pill-slot");
  const decisionFilter = container.querySelector("#audit-decision-filter");
  const searchInput = container.querySelector("#audit-search");
  const agentSelect = container.querySelector("#audit-agent");
  const rangeSelect = container.querySelector("#audit-range");
  const tableRegion = container.querySelector("#audit-table-region");
  const paginationEl = container.querySelector("#audit-pagination");
  const csvLink = container.querySelector("#export-csv");
  const jsonLink = container.querySelector("#export-json");
  agentSelect.value = state.agent_id;

  let currentEvents = initial.events || [];
  let total = initial.total || 0;

  function renderIntegrityPill() {
    if (chain.valid === true) {
      pillSlot.innerHTML = `<button class="integrity-pill integrity-ok" type="button" id="integrity-pill" title="View verification details">${icon("shieldCheck", 14)}<span>Chain intact · ${fmtNumber(chain.count)} events</span></button>`;
    } else if (chain.valid === false) {
      pillSlot.innerHTML = `<button class="integrity-pill integrity-bad" type="button" id="integrity-pill" title="View verification details">${icon("alertTriangle", 14)}<span>Chain broken at #${esc(chain.broken_at)}</span></button>`;
    } else {
      pillSlot.innerHTML = `<span class="integrity-pill integrity-unknown">${icon("shield", 14)}<span>Not verified</span></span>`;
    }
    pillSlot.querySelector("#integrity-pill")?.addEventListener("click", () => openVerifyModal(chain));
  }

  function updateExportLinks() {
    const base = buildParams(state, {});
    base.delete("limit");
    base.delete("offset");
    const csv = new URLSearchParams(base);
    csv.set("format", "csv");
    const json = new URLSearchParams(base);
    json.set("format", "json");
    csvLink.href = `/api/audit/export?${csv.toString()}`;
    jsonLink.href = `/api/audit/export?${json.toString()}`;
  }

  function actorCell(event) {
    const actorType = event.actor_type || "system";
    if (actorType === "system") {
      return `<div class="actor-cell"><span class="system-chip">${logoMarkInk(22)}<span>${esc(event.actor_name || "Comply")}</span></span></div>`;
    }
    const isAgent = actorType === "agent";
    return `
      <div class="actor-cell">
        ${avatar(event.actor_name || (isAgent ? "Agent" : "Operator"), "sm", isAgent)}
        <div class="actor-cell-copy">
          <strong>${esc(event.actor_name || (isAgent ? "Agent" : "Operator"))}</strong>
          <span>${isAgent ? "Agent" : "Operator"}</span>
        </div>
      </div>
    `;
  }

  function eventRow(event, index) {
    const meta = eventMeta(event.event_type);
    return `
      <tr class="clickable" data-event-index="${index}" tabindex="0">
        <td class="audit-time-cell">
          <span class="audit-time-main" title="${esc(fmtDateTime(event.ts))}">${esc(fmtAuditTime(event.ts))}</span>
          <span class="audit-time-sub">${esc(timeAgo(event.ts))}</span>
        </td>
        <td>
          <div class="event-cell">
            <span class="event-icon ${activityIconClass(meta.tone)}">${icon(meta.icon, 14)}</span>
            <div class="event-cell-copy">
              <strong>${esc(meta.label)}</strong>
              <span>${esc(event.event_type)}</span>
            </div>
          </div>
        </td>
        <td>${actorCell(event)}</td>
        <td>
          ${
            event.action
              ? `<div class="chip-wrap"><code class="action-pill">${esc(event.action)}</code></div>`
              : '<span class="muted">—</span>'
          }
          ${event.resource ? `<span class="cell-sub cell-mono" style="margin-top:4px;">${esc(event.resource)}</span>` : ""}
        </td>
        <td>${auditDecisionBadge(event.decision, event.event_type)}</td>
        <td><span class="reason-cell" title="${esc(event.reason || "")}">${event.reason ? esc(event.reason) : '<span class="muted">—</span>'}</span></td>
      </tr>
    `;
  }

  function hasActiveFilters() {
    return state.decision !== "all" || state.q || state.agent_id || state.range !== "7d";
  }

  function renderTable() {
    if (!currentEvents.length) {
      tableRegion.innerHTML = emptyState({
        iconName: "history",
        title: "No events match these filters",
        text: hasActiveFilters()
          ? "Try widening the time range or clearing the search and decision filters."
          : "Events will appear here as soon as agents or operators take action.",
        actionHtml: hasActiveFilters()
          ? `<button class="btn btn-secondary" type="button" data-action="reset-filters">Reset filters</button>`
          : "",
      });
    } else {
      tableRegion.innerHTML = `
        <div class="table-wrap">
          <table class="data audit-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Event</th>
                <th>Actor</th>
                <th>Action &amp; resource</th>
                <th>Decision</th>
                <th>Reason</th>
              </tr>
            </thead>
            <tbody>${currentEvents.map((event, index) => eventRow(event, index)).join("")}</tbody>
          </table>
        </div>
      `;
    }
    const start = total === 0 ? 0 : state.offset + 1;
    const end = Math.min(state.offset + state.limit, total);
    const page = Math.floor(state.offset / state.limit) + 1;
    const pages = Math.max(1, Math.ceil(total / state.limit));
    paginationEl.innerHTML = `
      <div class="audit-pagination">
        <span class="pagination-info">Showing <strong>${fmtNumber(start)}–${fmtNumber(end)}</strong> of <strong>${fmtNumber(total)}</strong> events</span>
        <div class="pagination-controls">
          <button class="btn btn-secondary btn-sm" type="button" id="audit-prev" ${state.offset <= 0 ? "disabled" : ""}>${icon("chevronLeft", 13)}<span>Previous</span></button>
          <span class="pagination-page">Page ${page} of ${pages}</span>
          <button class="btn btn-secondary btn-sm" type="button" id="audit-next" ${state.offset + state.limit >= total ? "disabled" : ""}><span>Next</span>${icon("chevronRight", 13)}</button>
        </div>
      </div>
    `;
    paginationEl.querySelector("#audit-prev")?.addEventListener("click", () => {
      if (state.offset <= 0) return;
      state.offset = Math.max(0, state.offset - state.limit);
      loadAudit();
    });
    paginationEl.querySelector("#audit-next")?.addEventListener("click", () => {
      if (state.offset + state.limit >= total) return;
      state.offset += state.limit;
      loadAudit();
    });
  }

  async function loadAudit({ scrollTop = false } = {}) {
    tableRegion.style.opacity = "0.55";
    tableRegion.style.pointerEvents = "none";
    try {
      const data = await api(`/api/audit?${buildParams(state, {}).toString()}`);
      if (!ctx.isCurrent()) return;
      currentEvents = data.events || [];
      total = data.total || 0;
      state.offset = data.offset || 0;
      renderTable();
      updateExportLinks();
      if (scrollTop) {
        container.querySelector(".audit-card")?.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    } catch (error) {
      toast(error.message || "Could not load audit events", "error");
    } finally {
      tableRegion.style.opacity = "";
      tableRegion.style.pointerEvents = "";
    }
  }

  function resetFilters() {
    state.decision = "all";
    state.q = "";
    state.agent_id = "";
    state.range = "7d";
    state.offset = 0;
    searchInput.value = "";
    agentSelect.value = "";
    rangeSelect.value = "7d";
    decisionFilter.querySelectorAll(".seg-btn").forEach((btn) => btn.classList.toggle("active", btn.dataset.decision === "all"));
    loadAudit();
    updateExportLinks();
  }

  // Bind filters
  decisionFilter.addEventListener("click", (event) => {
    const button = event.target.closest("[data-decision]");
    if (!button) return;
    state.decision = button.dataset.decision;
    state.offset = 0;
    decisionFilter.querySelectorAll(".seg-btn").forEach((btn) => btn.classList.toggle("active", btn === button));
    loadAudit();
  });

  let searchTimer = null;
  searchInput.addEventListener("input", () => {
    window.clearTimeout(searchTimer);
    searchTimer = window.setTimeout(() => {
      state.q = searchInput.value.trim();
      state.offset = 0;
      loadAudit();
    }, 260);
  });

  agentSelect.addEventListener("change", () => {
    state.agent_id = agentSelect.value;
    state.offset = 0;
    loadAudit();
  });

  rangeSelect.addEventListener("change", () => {
    state.range = rangeSelect.value;
    state.offset = 0;
    loadAudit();
  });

  container.querySelector("#audit-reset").addEventListener("click", resetFilters);

  tableRegion.addEventListener("click", (event) => {
    const actionEl = event.target.closest('[data-action="reset-filters"]');
    if (actionEl) {
      resetFilters();
      return;
    }
    const row = event.target.closest("tr[data-event-index]");
    if (!row) return;
    const item = currentEvents[Number(row.dataset.eventIndex)];
    if (item) openAuditDetail(item);
  });

  tableRegion.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" && event.key !== " ") return;
    const row = event.target.closest("tr[data-event-index]");
    if (!row) return;
    event.preventDefault();
    const item = currentEvents[Number(row.dataset.eventIndex)];
    if (item) openAuditDetail(item);
  });

  container.querySelector("#verify-chain-btn").addEventListener("click", async () => {
    const btn = container.querySelector("#verify-chain-btn");
    btn.disabled = true;
    btn.innerHTML = `<span class="spinner" style="border-color:var(--line-2);border-top-color:var(--green);"></span><span>Verifying…</span>`;
    try {
      chain = await api("/api/audit/verify");
      renderIntegrityPill();
      openVerifyModal(chain);
    } catch (error) {
      toast(error.message || "Could not verify the audit chain", "error");
    } finally {
      btn.disabled = false;
      btn.innerHTML = `${icon("shieldCheck", 15)}<span>Verify integrity</span>`;
    }
  });

  renderIntegrityPill();
  updateExportLinks();
  renderTable();
}

function buildParams(state, extra) {
  const params = new URLSearchParams();
  if (state.q) params.set("q", state.q);
  if (state.decision && state.decision !== "all") params.set("decision", state.decision);
  if (state.agent_id) params.set("agent_id", state.agent_id);
  if (state.range) params.set("range", state.range);
  params.set("limit", String(state.limit));
  params.set("offset", String(state.offset));
  for (const [key, value] of Object.entries(extra)) {
    if (value !== undefined && value !== null && value !== "") params.set(key, value);
  }
  return params;
}

function openVerifyModal(result) {
  const valid = result.valid === true;
  const body = `
    <div class="verify-result">
      <div class="verify-icon ${valid ? "ok" : "bad"}">${icon(valid ? "shieldCheck" : "alertTriangle", 26)}</div>
      <div class="verify-title">${valid ? "Audit chain intact" : "Tampering detected"}</div>
      <p class="verify-text">
        ${
          valid
            ? "Every event hash matches its contents and links cleanly to the previous event. No historical record has been altered or removed."
            : `Verification failed at event #${esc(result.broken_at)}. ${esc(result.reason || "The chain no longer matches the recorded hashes.")}`
        }
      </p>
      <div class="verify-meta">
        <div class="detail-row"><dt>Events checked</dt><dd>${fmtNumber(result.count || result.checked || 0)}</dd></div>
        <div class="detail-row">
          <dt>Head hash</dt>
          <dd>
            <div class="copy-inline">
              <code class="hash-value">${esc(result.head || "—")}</code>
              <button class="copy-mini" type="button" data-copy="${esc(result.head || "")}" aria-label="Copy head hash">${icon("copy", 12)}</button>
            </div>
          </dd>
        </div>
        ${!valid ? `<div class="detail-row"><dt>Broken at</dt><dd>Event #${esc(result.broken_at)}</dd></div>` : ""}
        <div class="detail-row"><dt>Verified</dt><dd>${esc(fmtDateTime(new Date().toISOString()))}</dd></div>
      </div>
      <p class="hash-note" style="text-align:left; width:100%;">Each event includes the SHA-256 hash of the previous event. For stronger tamper evidence, periodically anchor the head hash in an external append-only system.</p>
    </div>
  `;
  const footer = `
    ${valid ? `<button class="btn btn-secondary" type="button" data-copy="${esc(result.head || "")}" data-copy-message="Head hash copied">${icon("copy", 14)}<span>Copy head hash</span></button>` : ""}
    <button class="btn btn-primary" type="button" data-overlay-close>Done</button>
  `;
  openModal({ title: "Audit chain verification", subtitle: "SHA-256 hash chain · tamper-evident history", body, footer, size: "md" });
}
