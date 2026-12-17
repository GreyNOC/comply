// Agent detail: identity, effective access, credential controls, activity, and an inline policy simulator.

import { api, canManage, state } from "../api.js";
import { icon } from "../icons.js";
import {
  activityIconClass,
  auditDecisionBadge,
  avatar,
  badge,
  confirmDialog,
  emptyState,
  envBadge,
  errorState,
  esc,
  eventMeta,
  fmtDateTime,
  fmtDuration,
  loadingBlock,
  openAuditDetail,
  renderSimulationResult,
  riskBadge,
  statusBadge,
  timeAgo,
  toast,
} from "../ui.js";
import { openAgentForm, showApiKeyModal } from "./agents.js";

function simulatorDefaults(agent) {
  const map = {
    agt_finance_ops: {
      action: "payments:charge",
      resource: "payments/vendor/northwind-cloud",
      context: '{\n  "amount_usd": 1250,\n  "currency": "USD"\n}',
    },
    agt_support_triage: {
      action: "refunds:issue",
      resource: "refunds/order/ORD-88213",
      context: '{\n  "amount_usd": 420,\n  "currency": "USD"\n}',
    },
    agt_atlas_analyst: {
      action: "data:export",
      resource: "exports/q4-cohort",
      context: '{\n  "data_classification": "restricted"\n}',
    },
    agt_release_captain: {
      action: "deploy:delete",
      resource: "prod/legacy-db",
      context: "{}",
    },
    agt_research_scout: {
      action: "reports:publish",
      resource: "reports/q4-competitor-brief",
      context: "{}",
    },
    agt_growth_sdr: {
      action: "email:send",
      resource: "email/outbound",
      context: '{\n  "external_domain": true\n}',
    },
  };
  return map[agent.id] || { action: "web:search", resource: "web/search", context: "{}" };
}

function permissionChips(agent) {
  const base = agent.effective_permissions || [];
  const extra = (agent.potential_scopes || []).filter((p) => !base.includes(p));
  if (!base.length && !extra.length) {
    return '<span class="muted">No permissions granted. Assign a role or direct grant to give this agent access.</span>';
  }
  return `
    <div class="chip-wrap">
      ${base.map((perm) => `<code class="perm-chip" title="Static grant">${esc(perm)}</code>`).join("")}
      ${extra.map((perm) => `<code class="perm-chip perm-chip-extra" title="Granted by an allow policy — subject to its conditions and resource scope">${esc(perm)}</code>`).join("")}
    </div>
  `;
}

function roleRows(agent) {
  const roles = agent.roles || [];
  if (!roles.length) return '<span class="muted">No roles assigned.</span>';
  return `
    <div class="role-list">
      ${roles
        .map(
          (role) => `
            <div class="role-row">
              <span class="role-row-icon">${icon("key", 14)}</span>
              <div>
                <div class="role-row-name">${esc(role.name)}</div>
                <div class="role-row-desc">${esc(role.description || `${(role.permissions || []).length} permissions`)}</div>
              </div>
            </div>
          `
        )
        .join("")}
    </div>
  `;
}

function activityRows(events) {
  if (!events.length) {
    return emptyState({ iconName: "activity", title: "No activity yet", text: "Authorized calls, token exchanges, and admin actions will appear here." });
  }
  return `
    <div class="activity-list" id="agent-activity">
      ${events
        .map((event, index) => {
          const meta = eventMeta(event.event_type);
          return `
            <button class="activity-item" type="button" data-event-index="${index}">
              <span class="activity-icon ${activityIconClass(meta.tone)}">${icon(meta.icon, 14)}</span>
              <span class="activity-body">
                <span class="activity-top">
                  <strong>${esc(meta.label)}</strong>
                  ${auditDecisionBadge(event.decision, event.event_type)}
                </span>
                <span class="activity-reason">${esc(event.reason || event.action || "")}</span>
              </span>
              <span class="activity-when" title="${esc(event.ts || "")}">${esc(timeAgo(event.ts))}</span>
            </button>
          `;
        })
        .join("")}
    </div>
  `;
}

export async function render(container, ctx) {
  const agentId = ctx.segments[1];
  container.innerHTML = `<div class="page">${loadingBlock("Loading agent…")}</div>`;
  let agent;
  try {
    const data = await api(`/api/agents/${encodeURIComponent(agentId)}`);
    agent = data.agent;
  } catch (error) {
    if (!ctx.isCurrent()) return;
    if (error?.status === 404) {
      container.innerHTML = `
        <div class="page">
          <a class="back-link" href="#/agents">${icon("arrowLeft", 14)} Back to agents</a>
          <div class="card">
            ${emptyState({
              iconName: "bot",
              title: "Agent not found",
              text: `No agent exists with the ID "${agentId}". It may belong to another workspace.`,
              actionHtml: `<a class="btn btn-secondary" href="#/agents">View all agents</a>`,
            })}
          </div>
        </div>
      `;
      return;
    }
    container.innerHTML = `<div class="page">${errorState(error, { title: "Could not load agent" })}</div>`;
    return;
  }
  if (!ctx.isCurrent()) return;

  ctx.setTopbar?.(agent.name);
  const recentEvents = agent.recent_events || [];
  const shownEvents = recentEvents.slice(0, 8);
  const sim = simulatorDefaults(agent);
  const manage = canManage();
  const oneTime = state.oneTimeKey && state.oneTimeKey.agentId === agent.id ? state.oneTimeKey : null;

  const secretBanner = oneTime
    ? `
      <div class="secret-banner" id="secret-banner">
        <span class="secret-banner-icon">${icon("key", 16)}</span>
        <div class="secret-banner-copy">
          <strong>Copy this API key now — it will not be shown again</strong>
          <span>Comply stores only a hash of the key for ${esc(agent.name)}.</span>
        </div>
        <span class="secret-key">${esc(oneTime.apiKey)} <button class="copy-mini" type="button" data-copy="${esc(oneTime.apiKey)}" data-copy-message="API key copied" aria-label="Copy API key">${icon("copy", 13)}</button></span>
        <button class="icon-btn" type="button" id="secret-dismiss" aria-label="Dismiss">${icon("x", 16)}</button>
      </div>
    `
    : "";

  const statusNotice =
    agent.status === "suspended"
      ? `<div class="notice notice-warn"><span class="notice-icon">${icon("pause", 17)}</span><div><strong>Agent suspended.</strong> ${esc(agent.status_reason || "Suspended by an administrator.")} Existing tokens were revoked and new token requests are blocked until this agent is resumed.</div></div>`
      : agent.status === "revoked"
        ? `<div class="notice notice-danger"><span class="notice-icon">${icon("ban", 17)}</span><div><strong>Agent revoked.</strong> ${esc(agent.status_reason || "Revoked by an administrator.")} Its API key was deleted and it can no longer authenticate. This cannot be undone.</div></div>`
        : "";

  const actions =
    manage && agent.status !== "revoked"
      ? `
        <div class="agent-actions">
          <button class="btn btn-secondary" type="button" id="agent-edit">${icon("edit", 14)}<span>Edit access</span></button>
          ${
            agent.status === "active"
              ? `<button class="btn btn-secondary" type="button" id="agent-suspend">${icon("pause", 14)}<span>Suspend</span></button>`
              : ""
          }
          ${
            agent.status === "suspended"
              ? `<button class="btn btn-secondary" type="button" id="agent-resume">${icon("play", 14)}<span>Resume</span></button>`
              : ""
          }
          <button class="btn btn-danger-soft" type="button" id="agent-revoke">${icon("ban", 14)}<span>Revoke</span></button>
        </div>
      `
      : "";

  const overridesBlock =
    (agent.extra_permissions || []).length || (agent.denied_permissions || []).length
      ? `
        <div class="access-block">
          <div class="access-label">${icon("sliders", 12)} Direct overrides</div>
          ${
            (agent.extra_permissions || []).length
              ? `<div class="chip-wrap" style="margin-bottom:8px;"><span class="cell-sub" style="margin:0 2px 0 0;">Granted</span>${(agent.extra_permissions || []).map((p) => `<code class="perm-chip perm-chip-extra">${esc(p)}</code>`).join("")}</div>`
              : ""
          }
          ${
            (agent.denied_permissions || []).length
              ? `<div class="chip-wrap"><span class="cell-sub" style="margin:0 2px 0 0;">Denied</span>${(agent.denied_permissions || []).map((p) => `<code class="perm-chip" style="background:var(--red-soft);border-color:var(--red-line);color:var(--red-2);">${esc(p)}</code>`).join("")}</div>`
              : ""
          }
        </div>
      `
      : "";

  container.innerHTML = `
    <div class="page">
      <a class="back-link" href="#/agents">${icon("arrowLeft", 14)} All agents</a>

      ${secretBanner}

      <div class="agent-head">
        <div class="agent-head-main">
          ${avatar(agent.name, "xl", true)}
          <div class="agent-head-copy">
            <div class="agent-title-line">
              <h1 class="agent-title">${esc(agent.name)}</h1>
              ${statusBadge(agent.status)}
              ${envBadge(agent.environment)}
              ${riskBadge(agent.risk_tier)}
            </div>
            <div class="agent-id-line">
              <code class="id-mono">${esc(agent.id)}</code>
              <button class="copy-chip" type="button" data-copy="${esc(agent.id)}" data-copy-message="Agent ID copied">${icon("copy", 12)}<span>Copy ID</span></button>
              <span class="muted">·</span>
              <span class="cell-sub" style="margin:0;">${esc(agent.team_name || "No team")}</span>
            </div>
          </div>
        </div>
        ${actions}
      </div>

      ${statusNotice}

      <section class="card agent-meta-card">
        <p class="agent-purpose">${agent.purpose ? esc(agent.purpose) : '<span class="muted">No purpose recorded for this agent.</span>'}</p>
        <div class="agent-meta-grid">
          <div class="meta-item">
            <div class="meta-label">Owner</div>
            <div class="meta-value">${esc(agent.owner_name)}<span class="sub">${esc(agent.owner_email)}</span></div>
          </div>
          <div class="meta-item">
            <div class="meta-label">Team</div>
            <div class="meta-value">${esc(agent.team_name || "—")}<span class="sub">${esc(agent.team_id || "")}</span></div>
          </div>
          <div class="meta-item">
            <div class="meta-label">Model</div>
            <div class="meta-value">${esc(agent.model || "Not specified")}</div>
          </div>
          <div class="meta-item">
            <div class="meta-label">Created</div>
            <div class="meta-value">${esc(fmtDateTime(agent.created_at))}</div>
          </div>
          <div class="meta-item">
            <div class="meta-label">Last seen</div>
            <div class="meta-value">${esc(timeAgo(agent.last_seen_at))}<span class="sub">${agent.last_seen_at ? esc(fmtDateTime(agent.last_seen_at)) : "No activity yet"}</span></div>
          </div>
          <div class="meta-item">
            <div class="meta-label">Max token lifetime</div>
            <div class="meta-value">${esc(fmtDuration(agent.max_token_ttl_seconds))}</div>
          </div>
          <div class="meta-item">
            <div class="meta-label">Rate limit</div>
            <div class="meta-value">${esc(agent.rate_limit_per_min)} requests / min</div>
          </div>
          <div class="meta-item">
            <div class="meta-label">Risk tier</div>
            <div class="meta-value" style="text-transform:capitalize;">${esc(agent.risk_tier)}</div>
          </div>
        </div>
      </section>

      <div class="agent-grid">
        <div class="agent-col">
          <section class="card">
            <div class="card-head">
              <div>
                <h2 class="card-title">Access &amp; entitlements</h2>
                <p class="card-sub">Entitlements come from roles, direct grants, and matching allow policies. Live guardrails are evaluated on every request.</p>
              </div>
              ${manage ? `<button class="btn btn-secondary btn-sm" type="button" id="agent-edit-inline">${icon("edit", 13)} Edit</button>` : ""}
            </div>
            <div class="access-block" style="margin-top:0;">
              <div class="access-label">${icon("key", 12)} Assigned roles</div>
              ${roleRows(agent)}
            </div>
            <div class="access-block">
              <div class="access-label">${icon("shieldCheck", 12)} Effective permissions</div>
              ${permissionChips(agent)}
              <div class="perm-chip-extra-note">${icon("info", 12)} Highlighted chips come from allow policies and remain resource- and condition-scoped at runtime.</div>
            </div>
            ${overridesBlock}
          </section>

          <section class="card">
            <div class="card-head">
              <div>
                <h2 class="card-title">Test a request</h2>
                <p class="card-sub">Run a what-if through the real policy engine. Nothing executes and no audit event is written.</p>
              </div>
              <span class="badge badge-neutral">${icon("compass", 12)} Simulator</span>
            </div>
            <form class="sim-form" id="sim-form">
              <div class="sim-form-row">
                <div class="field">
                  <label for="sim-action">Action</label>
                  <input class="input input-mono" id="sim-action" type="text" placeholder="payments:charge" value="${esc(sim.action)}" autocomplete="off" spellcheck="false">
                </div>
                <div class="field">
                  <label for="sim-resource">Resource</label>
                  <input class="input input-mono" id="sim-resource" type="text" placeholder="payments/vendor/acme" value="${esc(sim.resource)}" autocomplete="off" spellcheck="false">
                </div>
              </div>
              <div class="field">
                <label for="sim-context">Request context <span class="muted" style="font-weight:400;">(JSON)</span></label>
                <textarea class="textarea textarea-mono" id="sim-context" rows="4" spellcheck="false">${esc(sim.context)}</textarea>
                <span class="hint">These fields drive policy conditions, e.g. <code class="inline-code">amount_usd</code>, <code class="inline-code">data_classification</code>, or <code class="inline-code">external_domain</code>. Server-verified fields like <code class="inline-code">env</code> cannot be overridden.</span>
              </div>
              <div>
                <button class="btn btn-dark" type="submit" id="sim-submit">${icon("play", 14)}<span>Run simulation</span></button>
              </div>
            </form>
            <div id="sim-result"></div>
          </section>

          <section class="card">
            <div class="card-head">
              <div>
                <h2 class="card-title">Recent activity</h2>
                <p class="card-sub">Latest decisions and lifecycle events for this agent.</p>
              </div>
              <a class="card-link" href="#/audit?agent_id=${encodeURIComponent(agent.id)}">Audit log ${icon("arrowRight", 12)}</a>
            </div>
            ${activityRows(shownEvents)}
          </section>
        </div>

        <div class="agent-col">
          <section class="card">
            <div class="card-head">
              <div>
                <h2 class="card-title">Credentials</h2>
                <p class="card-sub">Short-lived bearer tokens are minted from the agent API key on demand.</p>
              </div>
              <span class="stat-icon stat-icon-green">${icon("lock", 16)}</span>
            </div>
            <div class="cred-list">
              <div class="cred-row"><span class="cred-label">API key</span><span class="cred-value mono">${esc(agent.api_key_hint || "No active key")}</span></div>
              <div class="cred-row"><span class="cred-label">Signing algorithm</span><span class="cred-value">EdDSA · Ed25519</span></div>
              <div class="cred-row"><span class="cred-label">Max token lifetime</span><span class="cred-value">${esc(fmtDuration(agent.max_token_ttl_seconds))}</span></div>
              <div class="cred-row"><span class="cred-label">Rate limit</span><span class="cred-value">${esc(agent.rate_limit_per_min)} req / min</span></div>
              <div class="cred-row"><span class="cred-label">Token version</span><span class="cred-value mono">v${esc(agent.token_version)}</span></div>
              <div class="cred-row"><span class="cred-label">Last rotated</span><span class="cred-value" title="${esc(agent.api_key_rotated_at || "")}">${agent.api_key_rotated_at ? esc(timeAgo(agent.api_key_rotated_at)) : "Never"}</span></div>
            </div>
            ${
              manage && agent.status === "active"
                ? `<div class="cred-actions"><button class="btn btn-secondary btn-block" type="button" id="agent-rotate">${icon("refresh", 14)}<span>Rotate API key</span></button><p class="hint" style="margin-top:7px;">Rotation immediately revokes the old key and every token issued from it.</p></div>`
                : agent.status !== "active"
                  ? `<div class="cred-actions"><div class="readonly-note">${icon("lock", 14)} Credentials are ${agent.status === "revoked" ? "permanently revoked" : "locked while suspended"}.</div></div>`
                  : ""
            }
          </section>

          <section class="card">
            <div class="card-head">
              <div>
                <h2 class="card-title">Runtime guardrails</h2>
                <p class="card-sub">Applied on top of this agent's entitlements.</p>
              </div>
            </div>
            <div class="kv-list">
              <div class="kv-row"><span class="kv-label">Default posture</span><span class="kv-value">Deny unless entitled</span></div>
              <div class="kv-row"><span class="kv-label">Precedence</span><span class="kv-value">Deny › Approval › Allow</span></div>
              <div class="kv-row"><span class="kv-label">Missing context</span><span class="kv-value">Guardrails fail safe</span></div>
              <div class="kv-row"><span class="kv-label">Token scope</span><span class="kv-value">Must include the action</span></div>
              <div class="kv-row"><span class="kv-label">Execution audit</span><span class="kv-value">Outcome + duration reported</span></div>
            </div>
            <div style="margin-top:13px;">
              <a class="btn btn-secondary btn-block" href="#/policies">${icon("shield", 14)}<span>View all policies</span></a>
            </div>
          </section>
        </div>
      </div>
    </div>
  `;

  // --- Event bindings -------------------------------------------------------

  const dismissSecret = container.querySelector("#secret-dismiss");
  if (dismissSecret) {
    dismissSecret.addEventListener("click", () => {
      state.oneTimeKey = null;
      container.querySelector("#secret-banner")?.remove();
    });
  }

  const handleEdit = () => {
    openAgentForm({
      agent,
      onSaved: async () => {
        await ctx.refreshCounts({ refreshMeta: true });
        ctx.reload();
      },
    });
  };
  container.querySelector("#agent-edit")?.addEventListener("click", handleEdit);
  container.querySelector("#agent-edit-inline")?.addEventListener("click", handleEdit);

  container.querySelector("#agent-suspend")?.addEventListener("click", async () => {
    const ok = await confirmDialog({
      title: `Suspend ${agent.name}?`,
      message:
        "The agent's API key stays on file, but every existing token is revoked and new token requests are blocked. You can resume the agent later.",
      confirmLabel: "Suspend agent",
      danger: true,
      iconName: "pause",
    });
    if (!ok) return;
    try {
      await api(`/api/agents/${encodeURIComponent(agent.id)}/suspend`, { method: "POST", body: {} });
      toast(`${agent.name} suspended`, "success", "All issued tokens were revoked");
      await ctx.refreshCounts({ refreshMeta: true });
      ctx.reload();
    } catch (error) {
      toast(error.message || "Could not suspend agent", "error");
    }
  });

  container.querySelector("#agent-resume")?.addEventListener("click", async () => {
    const ok = await confirmDialog({
      title: `Resume ${agent.name}?`,
      message: "The agent will be able to request new tokens with its existing API key. Previously issued tokens stay revoked.",
      confirmLabel: "Resume agent",
      iconName: "play",
    });
    if (!ok) return;
    try {
      await api(`/api/agents/${encodeURIComponent(agent.id)}/resume`, { method: "POST", body: {} });
      toast(`${agent.name} resumed`, "success");
      await ctx.refreshCounts({ refreshMeta: true });
      ctx.reload();
    } catch (error) {
      toast(error.message || "Could not resume agent", "error");
    }
  });

  container.querySelector("#agent-revoke")?.addEventListener("click", async () => {
    const ok = await confirmDialog({
      title: `Revoke ${agent.name}?`,
      message:
        "This is permanent. The API key is deleted, all tokens are revoked, and the agent can never authenticate again. Audit history is preserved.",
      confirmLabel: "Revoke permanently",
      danger: true,
      iconName: "ban",
      requireText: agent.name,
    });
    if (!ok) return;
    try {
      await api(`/api/agents/${encodeURIComponent(agent.id)}/revoke`, { method: "POST", body: {} });
      toast(`${agent.name} revoked`, "success", "Credentials deleted and tokens invalidated");
      await ctx.refreshCounts({ refreshMeta: true });
      ctx.reload();
    } catch (error) {
      toast(error.message || "Could not revoke agent", "error");
    }
  });

  const handleRotate = async () => {
    const ok = await confirmDialog({
      title: "Rotate API key?",
      message:
        "The current key and every token issued from it stop working immediately. Update the agent's environment with the new key to restore access.",
      confirmLabel: "Rotate key",
      iconName: "refresh",
    });
    if (!ok) return;
    try {
      const data = await api(`/api/agents/${encodeURIComponent(agent.id)}/rotate-key`, { method: "POST", body: {} });
      showApiKeyModal({
        agent: data.agent,
        apiKey: data.api_key,
        title: "API key rotated",
        subtitle: "The previous key and all previously issued tokens are no longer valid.",
        warning: "Store this new API key now. Comply stores only a hash and cannot display it again.",
        doneLabel: "Done",
        onDone: async () => {
          await ctx.refreshCounts({ refreshMeta: false });
          ctx.reload();
        },
      });
    } catch (error) {
      toast(error.message || "Could not rotate API key", "error");
    }
  };
  container.querySelector("#agent-rotate")?.addEventListener("click", handleRotate);

  const activity = container.querySelector("#agent-activity");
  if (activity) {
    activity.addEventListener("click", (event) => {
      const button = event.target.closest("[data-event-index]");
      if (!button) return;
      const item = shownEvents[Number(button.dataset.eventIndex)];
      if (item) openAuditDetail(item);
    });
  }

  const simForm = container.querySelector("#sim-form");
  const simSubmit = container.querySelector("#sim-submit");
  const simResult = container.querySelector("#sim-result");
  simForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const action = container.querySelector("#sim-action").value.trim();
    const resource = container.querySelector("#sim-resource").value.trim() || "*";
    const rawContext = container.querySelector("#sim-context").value.trim();
    if (!action) {
      toast("Enter an action to simulate, e.g. payments:charge", "error");
      container.querySelector("#sim-action").focus();
      return;
    }
    let context = {};
    if (rawContext) {
      try {
        context = JSON.parse(rawContext);
      } catch {
        toast("Context must be valid JSON.", "error");
        container.querySelector("#sim-context").focus();
        return;
      }
      if (context === null || Array.isArray(context) || typeof context !== "object") {
        toast("Context must be a JSON object, for example {\"amount_usd\": 750}.", "error");
        return;
      }
    }
    simSubmit.disabled = true;
    simSubmit.innerHTML = `<span class="spinner" style="border-color: rgba(255,255,255,.35); border-top-color:#fff;"></span><span>Simulating…</span>`;
    try {
      const result = await api("/api/simulate", {
        method: "POST",
        body: { agent_id: agent.id, action, resource, context },
      });
      simResult.innerHTML = renderSimulationResult(result);
      simResult.scrollIntoView({ behavior: "smooth", block: "nearest" });
    } catch (error) {
      simResult.innerHTML = `<div class="notice notice-danger" style="margin-top:14px;"><span class="notice-icon">${icon("alertCircle", 16)}</span><div>${esc(error.message || "Simulation failed.")}</div></div>`;
    } finally {
      simSubmit.disabled = false;
      simSubmit.innerHTML = `${icon("play", 14)}<span>Run simulation</span>`;
    }
  });
}
