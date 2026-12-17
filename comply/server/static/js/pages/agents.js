// Agents directory, registration/edit drawer, and one-time API key modal.

import { api, canManage, loadMeta, state } from "../api.js";
import { icon } from "../icons.js";
import {
  avatar,
  badge,
  codeBlock,
  emptyState,
  envBadge,
  errorState,
  esc,
  fmtDuration,
  loadingBlock,
  openDrawer,
  openModal,
  riskBadge,
  splitList,
  statusBadge,
  timeAgo,
  toast,
} from "../ui.js";

export async function render(container, ctx) {
  container.innerHTML = `<div class="page">${loadingBlock("Loading agents…")}</div>`;
  let agents;
  let meta;
  try {
    const [agentsData, metaData] = await Promise.all([api("/api/agents"), loadMeta(true)]);
    agents = agentsData.agents || [];
    meta = metaData;
  } catch (error) {
    if (!ctx.isCurrent()) return;
    container.innerHTML = `<div class="page">${errorState(error, { title: "Could not load agents" })}</div>`;
    return;
  }
  if (!ctx.isCurrent()) return;

  const filters = { status: "all", q: "", team: "all" };
  const counts = {
    all: agents.length,
    active: agents.filter((a) => a.status === "active").length,
    suspended: agents.filter((a) => a.status === "suspended").length,
    revoked: agents.filter((a) => a.status === "revoked").length,
  };

  const teamOptions = (meta.teams || [])
    .map((team) => `<option value="${esc(team.id)}">${esc(team.name)}</option>`)
    .join("");

  container.innerHTML = `
    <div class="page">
      <div class="page-head">
        <div class="page-head-copy">
          <div class="page-eyebrow">Identities</div>
          <h1 class="page-title">Agents</h1>
          <p class="page-sub">Every agent gets a unique identity, scoped roles, and short-lived credentials. Suspend or revoke an identity to cut off access immediately.</p>
        </div>
        <div class="page-actions">
          <button class="btn btn-secondary" type="button" id="agents-refresh" title="Refresh">${icon("refresh", 15)}<span>Refresh</span></button>
          ${
            canManage()
              ? `<button class="btn btn-primary" type="button" id="new-agent-btn">${icon("plus", 15)}<span>Register agent</span></button>`
              : ""
          }
        </div>
      </div>

      <div class="filters-row">
        <div class="segmented" id="agent-status-filter" role="group" aria-label="Filter agents by status">
          ${[
            ["all", "All"],
            ["active", "Active"],
            ["suspended", "Suspended"],
            ["revoked", "Revoked"],
          ]
            .map(
              ([value, label]) =>
                `<button class="seg-btn${value === "all" ? " active" : ""}" type="button" data-status="${value}">${label}<span class="seg-count">${counts[value]}</span></button>`
            )
            .join("")}
        </div>
        <div class="search-box">
          ${icon("search", 16)}
          <input class="input" id="agent-search" type="search" placeholder="Search agents, owners, teams…" aria-label="Search agents">
        </div>
        <select class="select select-inline" id="agent-team-filter" aria-label="Filter by team">
          <option value="all">All teams</option>
          ${teamOptions}
        </select>
      </div>

      <div class="card agents-card" id="agents-region"></div>
    </div>
  `;

  const region = container.querySelector("#agents-region");
  const searchInput = container.querySelector("#agent-search");
  const teamSelect = container.querySelector("#agent-team-filter");
  const statusFilter = container.querySelector("#agent-status-filter");

  const filteredAgents = () => {
    const q = filters.q.trim().toLowerCase();
    return agents.filter((agent) => {
      if (filters.status !== "all" && agent.status !== filters.status) return false;
      if (filters.team !== "all" && agent.team_id !== filters.team) return false;
      if (!q) return true;
      const haystack = [
        agent.name,
        agent.id,
        agent.owner_name,
        agent.owner_email,
        agent.team_name,
        agent.model,
        ...(agent.role_names || []),
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });
  };

  const roleChips = (agent) => {
    const roles = agent.role_names || [];
    const shown = roles.slice(0, 2).map((name) => `<span class="role-chip">${esc(name)}</span>`);
    if (roles.length > 2) shown.push(`<span class="role-chip role-chip-extra">+${roles.length - 2}</span>`);
    const direct = (agent.extra_permissions || []).length;
    if (direct) shown.push(`<span class="role-chip role-chip-extra" title="${esc((agent.extra_permissions || []).join(", "))}">+${direct} direct</span>`);
    if (!shown.length) return '<span class="muted">No access</span>';
    return `<div class="role-chips">${shown.join("")}</div>`;
  };

  const rowHtml = (agent) => `
    <tr class="clickable" data-agent-id="${esc(agent.id)}" tabindex="0" aria-label="Open ${esc(agent.name)}">
      <td>
        <div class="agent-cell">
          ${avatar(agent.name, "md", true)}
          <div class="agent-cell-copy">
            <span class="agent-name-link">${esc(agent.name)}</span>
            <span class="agent-name-sub"><span class="id-mono">${esc(agent.id)}</span></span>
          </div>
        </div>
      </td>
      <td>${esc(agent.team_name || "—")}</td>
      <td>
        <div class="cell-owner">
          <strong>${esc(agent.owner_name || "—")}</strong>
          <span>${esc(agent.owner_email || "")}</span>
        </div>
      </td>
      <td><div class="access-cell">${roleChips(agent)}</div></td>
      <td>${envBadge(agent.environment)}</td>
      <td>${riskBadge(agent.risk_tier)}</td>
      <td>
        <span title="${esc(agent.status_reason || "")}">${statusBadge(agent.status)}</span>
        ${agent.status_reason && agent.status !== "active" ? `<span class="cell-sub status-reason-hint" title="${esc(agent.status_reason)}">${esc(agent.status_reason)}</span>` : ""}
      </td>
      <td><span class="cell-sub" style="margin-top:0; white-space:nowrap;">${esc(timeAgo(agent.last_seen_at))}</span></td>
      <td><span class="row-chevron">${icon("chevronRight", 16)}</span></td>
    </tr>
  `;

  const renderRegion = () => {
    const rows = filteredAgents();
    if (!agents.length) {
      region.innerHTML = emptyState({
        iconName: "bot",
        title: "Register your first agent",
        text: "Create an identity for each AI agent, assign least-privilege roles, and wrap its tools with the Comply SDK.",
        actionHtml: canManage()
          ? `<button class="btn btn-primary" type="button" data-action="new-agent">${icon("plus", 15)} Register agent</button>`
          : "",
      });
      return;
    }
    if (!rows.length) {
      region.innerHTML = emptyState({
        iconName: "search",
        title: "No agents match these filters",
        text: "Try a different search, team, or status.",
        actionHtml: `<button class="btn btn-secondary" type="button" data-action="clear-filters">Clear filters</button>`,
      });
      return;
    }
    region.innerHTML = `
      <div class="table-wrap">
        <table class="data agents-table">
          <thead>
            <tr>
              <th>Agent</th>
              <th>Team</th>
              <th>Owner</th>
              <th>Access</th>
              <th>Environment</th>
              <th>Risk</th>
              <th>Status</th>
              <th>Last seen</th>
              <th><span class="sr-only">Open</span></th>
            </tr>
          </thead>
          <tbody>${rows.map(rowHtml).join("")}</tbody>
        </table>
      </div>
    `;
  };

  const openCreate = () => {
    openAgentForm({
      agent: null,
      onSaved: async (agent, apiKey) => {
        state.oneTimeKey = apiKey ? { agentId: agent.id, apiKey } : null;
        await ctx.refreshCounts({ refreshMeta: true });
        ctx.navigate(`#/agents/${encodeURIComponent(agent.id)}`);
      },
    });
  };

  statusFilter.addEventListener("click", (event) => {
    const button = event.target.closest("[data-status]");
    if (!button) return;
    filters.status = button.dataset.status;
    statusFilter.querySelectorAll(".seg-btn").forEach((btn) => btn.classList.toggle("active", btn === button));
    renderRegion();
  });

  searchInput.addEventListener("input", () => {
    filters.q = searchInput.value;
    renderRegion();
  });

  teamSelect.addEventListener("change", () => {
    filters.team = teamSelect.value;
    renderRegion();
  });

  region.addEventListener("click", (event) => {
    const action = event.target.closest("[data-action]");
    if (action) {
      if (action.dataset.action === "new-agent") openCreate();
      if (action.dataset.action === "clear-filters") {
        filters.status = "all";
        filters.q = "";
        filters.team = "all";
        searchInput.value = "";
        teamSelect.value = "all";
        statusFilter.querySelectorAll(".seg-btn").forEach((btn) => btn.classList.toggle("active", btn.dataset.status === "all"));
        renderRegion();
      }
      return;
    }
    const row = event.target.closest("tr[data-agent-id]");
    if (row) ctx.navigate(`#/agents/${encodeURIComponent(row.dataset.agentId)}`);
  });

  region.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" && event.key !== " ") return;
    const row = event.target.closest("tr[data-agent-id]");
    if (!row) return;
    event.preventDefault();
    ctx.navigate(`#/agents/${encodeURIComponent(row.dataset.agentId)}`);
  });

  container.querySelector("#new-agent-btn")?.addEventListener("click", openCreate);
  container.querySelector("#agents-refresh")?.addEventListener("click", () => ctx.reload());

  renderRegion();

  if (ctx.params.new === "1" && canManage()) {
    window.history.replaceState(null, "", "#/agents");
    openCreate();
  }
}

function ttlOptions(selected) {
  const options = [
    [300, "5 minutes"],
    [900, "15 minutes"],
    [1800, "30 minutes"],
    [3600, "60 minutes"],
  ];
  if (!options.some(([value]) => value === selected)) {
    options.push([selected, `${fmtDuration(selected)} (current)`]);
  }
  options.sort((a, b) => a[0] - b[0]);
  return options
    .map(([value, label]) => `<option value="${value}"${value === selected ? " selected" : ""}>${esc(label)}</option>`)
    .join("");
}

export async function openAgentForm({ agent = null, onSaved }) {
  const editing = !!agent;
  let meta;
  try {
    meta = await loadMeta();
  } catch (error) {
    toast(error.message || "Could not load workspace metadata", "error");
    return;
  }

  const teamOptions = (meta.teams || [])
    .map(
      (team) =>
        `<option value="${esc(team.id)}"${agent?.team_id === team.id ? " selected" : ""}>${esc(team.name)}</option>`
    )
    .join("");
  const envOptions = (meta.environments || [])
    .map(
      (env) =>
        `<option value="${esc(env.value)}"${(agent?.environment || "production") === env.value ? " selected" : ""}>${esc(env.label)}</option>`
    )
    .join("");
  const riskOptions = (meta.risk_tiers || [])
    .map(
      (risk) =>
        `<option value="${esc(risk.value)}"${(agent?.risk_tier || "medium") === risk.value ? " selected" : ""}>${esc(risk.label)}</option>`
    )
    .join("");
  const roleOptions = (meta.roles || [])
    .map((role) => {
      const checked = (agent?.role_ids || []).includes(role.id);
      const perms = (role.permissions || []).join(", ");
      return `
        <label class="check-card" title="${esc(perms)}">
          <input type="checkbox" name="role_ids" value="${esc(role.id)}"${checked ? " checked" : ""}>
          <span>
            <strong>${esc(role.name)}</strong>
            <span>${esc(role.description || `${(role.permissions || []).length} permissions`)}</span>
          </span>
        </label>
      `;
    })
    .join("");

  const body = `
    <form id="agent-form" autocomplete="off">
      <div class="form-error" id="agent-form-error" role="alert"></div>

      <div class="form-section">
        <div class="form-section-head">
          <div class="form-section-title">Identity</div>
          <div class="form-section-desc">Who this agent is, who owns it, and where it operates.</div>
        </div>
        <div class="form-grid">
          <div class="field">
            <label for="agent-name">Agent name <span class="req">*</span></label>
            <input class="input" id="agent-name" name="name" type="text" required maxlength="80" placeholder="e.g. Billing Reconciler" value="${esc(agent?.name || "")}" data-autofocus>
          </div>
          <div class="field">
            <label for="agent-model">Model</label>
            <input class="input" id="agent-model" name="model" type="text" maxlength="80" placeholder="e.g. claude-sonnet-4.5" value="${esc(agent?.model || "")}">
          </div>
          <div class="field field-full">
            <label for="agent-purpose">Purpose</label>
            <textarea class="textarea" id="agent-purpose" name="purpose" maxlength="600" placeholder="What is this agent allowed to do, and why does it exist?">${esc(agent?.purpose || "")}</textarea>
            <span class="hint">Visible to reviewers when the agent requests approval for a sensitive action.</span>
          </div>
          <div class="field">
            <label for="agent-owner-name">Owner name <span class="req">*</span></label>
            <input class="input" id="agent-owner-name" name="owner_name" type="text" required maxlength="80" placeholder="Accountable person" value="${esc(agent?.owner_name || "")}">
          </div>
          <div class="field">
            <label for="agent-owner-email">Owner email <span class="req">*</span></label>
            <input class="input" id="agent-owner-email" name="owner_email" type="email" required maxlength="160" placeholder="owner@company.com" value="${esc(agent?.owner_email || "")}">
          </div>
          <div class="field">
            <label for="agent-team">Team <span class="req">*</span></label>
            <select class="select" id="agent-team" name="team_id" required>
              <option value="" disabled${agent ? "" : " selected"}>Select a team</option>
              ${teamOptions}
            </select>
            ${(meta.teams || []).length ? "" : '<span class="hint">No teams yet. Add one in <a href="#/settings">Settings</a> before registering an agent.</span>'}
          </div>
          <div class="field">
            <label for="agent-environment">Environment</label>
            <select class="select" id="agent-environment" name="environment">${envOptions}</select>
          </div>
          <div class="field">
            <label for="agent-risk">Risk tier</label>
            <select class="select" id="agent-risk" name="risk_tier">${riskOptions}</select>
            <span class="hint">Used by policies as the <code class="inline-code">risk_tier</code> context field.</span>
          </div>
        </div>
      </div>

      <div class="form-section">
        <div class="form-section-head">
          <div class="form-section-title">Access</div>
          <div class="form-section-desc">Roles grant baseline entitlements. Guardrails and default-deny are applied on top at runtime.</div>
        </div>
        <div class="role-option-grid check-grid">${roleOptions || '<span class="muted">No roles exist yet.</span>'}</div>

        <details class="advanced"${(agent?.extra_permissions?.length || agent?.denied_permissions?.length) ? " open" : ""}>
          <summary>Direct permission overrides</summary>
          <div class="advanced-body">
            <div class="form-grid">
              <div class="field">
                <label for="agent-extra-perms">Extra permissions</label>
                <input class="input input-mono" id="agent-extra-perms" name="extra_permissions" type="text" placeholder="iam:delegate, email:send" value="${esc((agent?.extra_permissions || []).join(", "))}">
                <span class="hint">Comma-separated action patterns granted in addition to roles.</span>
              </div>
              <div class="field">
                <label for="agent-denied-perms">Denied permissions</label>
                <input class="input input-mono" id="agent-denied-perms" name="denied_permissions" type="text" placeholder="payments:charge, reports:*" value="${esc((agent?.denied_permissions || []).join(", "))}">
                <span class="hint">Removed from all role grants for this agent. Denies always win.</span>
              </div>
            </div>
          </div>
        </details>
      </div>

      <div class="form-section">
        <div class="form-section-head">
          <div class="form-section-title">Credential limits</div>
          <div class="form-section-desc">Tokens are short-lived by design; every call is authorized live.</div>
        </div>
        <div class="form-grid">
          <div class="field">
            <label for="agent-ttl">Max token lifetime</label>
            <select class="select" id="agent-ttl" name="max_token_ttl_seconds">${ttlOptions(Number(agent?.max_token_ttl_seconds || 900))}</select>
            <span class="hint">Effective lifetime is also capped by the workspace maximum.</span>
          </div>
          <div class="field">
            <label for="agent-rate">Rate limit · requests / minute</label>
            <input class="input" id="agent-rate" name="rate_limit_per_min" type="number" min="1" max="100000" step="1" required value="${esc(agent?.rate_limit_per_min || 60)}">
            <span class="hint">Sliding-window cap on authorization requests. Excess requests are denied and audited.</span>
          </div>
        </div>
      </div>
    </form>
  `;

  const footer = `
    <span class="foot-note">${editing ? "Changes apply on the next authorization request." : "An API key will be shown once after registration."}</span>
    <button class="btn btn-secondary" type="button" data-overlay-close>Cancel</button>
    <button class="btn btn-primary" type="submit" form="agent-form" id="agent-form-submit">${editing ? "Save changes" : "Register agent"}</button>
  `;

  openDrawer({
    title: editing ? `Edit ${agent.name}` : "Register an agent",
    subtitle: editing
      ? "Adjust roles, direct overrides, and credential limits for this identity."
      : "Create a verifiable identity, bind least-privilege roles, and issue a one-time API key.",
    body,
    footer,
    size: "lg",
    onMount: (panel, { close }) => {
      const form = panel.querySelector("#agent-form");
      const errorBox = panel.querySelector("#agent-form-error");
      const submitBtn = panel.querySelector("#agent-form-submit");

      const showError = (message) => {
        errorBox.innerHTML = `${icon("alertCircle", 15)}<span>${esc(message)}</span>`;
        errorBox.classList.add("show");
        errorBox.scrollIntoView({ block: "nearest", behavior: "smooth" });
      };

      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        errorBox.classList.remove("show");
        const fd = new FormData(form);
        const payload = {
          name: String(fd.get("name") || "").trim(),
          purpose: String(fd.get("purpose") || "").trim(),
          owner_name: String(fd.get("owner_name") || "").trim(),
          owner_email: String(fd.get("owner_email") || "").trim(),
          team_id: String(fd.get("team_id") || ""),
          environment: String(fd.get("environment") || "production"),
          model: String(fd.get("model") || "").trim(),
          risk_tier: String(fd.get("risk_tier") || "medium"),
          role_ids: fd.getAll("role_ids"),
          extra_permissions: splitList(fd.get("extra_permissions")),
          denied_permissions: splitList(fd.get("denied_permissions")),
          max_token_ttl_seconds: Number(fd.get("max_token_ttl_seconds")),
          rate_limit_per_min: Number(fd.get("rate_limit_per_min")),
        };
        if (!payload.name || !payload.owner_name || !payload.owner_email || !payload.team_id) {
          showError("Name, owner, team, and a valid owner email are required.");
          return;
        }
        submitBtn.disabled = true;
        submitBtn.innerHTML = `<span class="spinner" style="border-color: rgba(255,255,255,.35); border-top-color:#fff;"></span><span>Saving…</span>`;
        try {
          if (editing) {
            const data = await api(`/api/agents/${encodeURIComponent(agent.id)}`, { method: "PATCH", body: payload });
            close("saved");
            toast("Agent updated", "success", `${data.agent.name} is up to date`);
            await onSaved?.(data.agent);
          } else {
            const data = await api("/api/agents", { method: "POST", body: payload });
            close("created");
            showApiKeyModal({
              agent: data.agent,
              apiKey: data.api_key,
              title: "Agent registered",
              subtitle: `${data.agent.name} can now exchange its API key for short-lived tokens.`,
              doneLabel: "Open agent",
              onDone: () => onSaved?.(data.agent, data.api_key),
            });
          }
        } catch (error) {
          showError(error.message || "Could not save agent.");
          submitBtn.disabled = false;
          submitBtn.innerHTML = editing ? "Save changes" : "Register agent";
        }
      });
    },
  });
}

export function showApiKeyModal({
  agent,
  apiKey,
  title = "Agent registered",
  subtitle = "",
  warning = "Store this API key now. Comply stores only a hash and cannot display it again.",
  doneLabel = "Open agent",
  onDone,
}) {
  const origin = window.location.origin;
  const snippet = `import os
from comply import Comply

comply = Comply(
    base_url="${origin}",
    api_key=os.environ["COMPLY_API_KEY"],
)

@comply.tool("web:search", resource="web/search")
def search_web(query: str) -> dict:
    return search_client.search(query)
`;
  const body = `
    <div class="api-key-callout">
      <div class="api-key-icon">${icon("checkCircle", 22)}</div>
      <div>
        <strong>Identity created for ${esc(agent.name)}</strong>
        <p>${esc(warning)}</p>
      </div>
    </div>
    <div class="secret-box">
      <div class="secret-box-head">
        <span>Agent API key</span>
        <span class="id-mono">${esc(agent.id)}</span>
      </div>
      <div class="secret-value-row">
        <code class="secret-value">${esc(apiKey)}</code>
        <button class="btn btn-secondary btn-sm copy-secret" type="button" data-copy="${esc(apiKey)}" data-copy-message="API key copied">${icon("copy", 13)}<span>Copy</span></button>
      </div>
    </div>
    <div class="api-key-next">
      <div class="mini-label">Use it in your agent</div>
      ${codeBlock({ code: snippet, title: "agent.py", language: "python" })}
      <p class="api-key-note">${icon("info", 13)} Set <code class="inline-code">COMPLY_API_KEY</code> in your agent's environment. The SDK exchanges it for a short-lived Ed25519 token automatically.</p>
    </div>
  `;
  const footer = `<button class="btn btn-primary" type="button" id="api-key-done">${esc(doneLabel)} ${icon("arrowRight", 14)}</button>`;
  let handled = false;
  let closeRef = null;
  const finish = () => {
    if (handled) return;
    handled = true;
    onDone?.({ agent, apiKey });
  };
  const modal = openModal({
    title,
    subtitle,
    body,
    footer,
    size: "md",
    onClose: () => {
      if (!handled) {
        handled = true;
        onDone?.({ agent, apiKey });
      }
    },
    onMount: (panel, { close }) => {
      closeRef = close;
      panel.querySelector("#api-key-done").addEventListener("click", () => {
        finish();
        closeRef?.("done");
      });
    },
  });
  return modal;
}
