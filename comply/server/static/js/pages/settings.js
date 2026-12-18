// Workspace settings: defaults, teams, signing trust, and at-a-glance admin reference.

import { api, applyWorkspace, canManage, loadMeta, state } from "../api.js";
import { icon } from "../icons.js";
import { badge, confirmDialog, errorState, esc, fmtNumber, loadingBlock, toast } from "../ui.js";

export async function render(container, ctx) {
  container.innerHTML = `<div class="page">${loadingBlock("Loading settings…")}</div>`;
  let payload;
  let meta;
  try {
    const [settingsData, metaData] = await Promise.all([api("/api/settings"), loadMeta(true)]);
    payload = settingsData;
    meta = metaData;
  } catch (error) {
    if (!ctx.isCurrent()) return;
    container.innerHTML = `<div class="page">${errorState(error, { title: "Could not load settings" })}</div>`;
    return;
  }
  if (!ctx.isCurrent()) return;

  const settings = payload.settings || {};
  const system = payload.system || {};
  const manage = canManage();
  const teams = meta.teams || [];
  const counts = system.counts || {};
  const lockdown = Boolean(settings.lockdown);
  const workspaceName = settings.workspace_name || state.workspace.name || "this workspace";

  container.innerHTML = `
    <div class="page">
      <div class="page-head">
        <div class="page-head-copy">
          <div class="page-eyebrow">Workspace</div>
          <h1 class="page-title">Settings</h1>
          <p class="page-sub">Configure workspace defaults, operator teams, and the signing trust that downstream services use to verify Comply tokens.</p>
        </div>
        <div class="page-actions">
          <button class="btn btn-secondary" type="button" id="settings-refresh">${icon("refresh", 15)}<span>Refresh</span></button>
        </div>
      </div>

      <div class="settings-grid">
        <div class="settings-col">
          <section class="card">
            <div class="card-head">
              <div>
                <h2 class="card-title">Workspace defaults</h2>
                <p class="card-sub">Applies to approval expiry and token lifetimes across all agents.</p>
              </div>
              ${manage ? badge("Admin editable", "violet", { iconName: "lock" }) : badge("Read only", "neutral", { iconName: "lock" })}
            </div>
            ${
              manage
                ? ""
                : `<div class="readonly-note" style="margin-bottom:14px;">${icon("lock", 14)} <span>Only workspace administrators can change these settings.</span></div>`
            }
            <form id="settings-form" autocomplete="off">
              <div class="form-error" id="settings-error" role="alert"></div>
              <div class="form-grid">
                <div class="field field-full">
                  <label for="setting-workspace">Workspace name</label>
                  <input class="input" id="setting-workspace" type="text" maxlength="60" value="${esc(settings.workspace_name || "")}" ${manage ? "" : "disabled"}>
                </div>
                <div class="field field-full">
                  <label for="setting-public-url">Public URL</label>
                  <div class="input-group">
                    <input class="input input-mono" id="setting-public-url" type="text" value="${esc(system.public_url || "")}" readonly>
                    <button class="btn btn-secondary" type="button" data-copy="${esc(system.public_url || "")}" data-copy-message="Public URL copied" aria-label="Copy public URL">${icon("copy", 14)}</button>
                  </div>
                  <span class="hint">Used as the token issuer and in approval links. Configure with <code class="inline-code">--public-url</code> or <code class="inline-code">COMPLY_PUBLIC_URL</code>.</span>
                </div>
                <div class="field">
                  <label for="setting-approval-ttl">Approval TTL · minutes</label>
                  <input class="input" id="setting-approval-ttl" type="number" min="1" max="1440" step="1" value="${esc(settings.approval_ttl_minutes)}" ${manage ? "" : "disabled"}>
                  <span class="hint">How long a pending request waits for a reviewer before expiring.</span>
                </div>
                <div class="field">
                  <label for="setting-default-ttl">Default token TTL · minutes</label>
                  <input class="input" id="setting-default-ttl" type="number" min="1" max="1440" step="1" value="${esc(settings.default_token_ttl_minutes)}" ${manage ? "" : "disabled"}>
                  <span class="hint">Lifetime requested by the SDK when it does not specify one.</span>
                </div>
                <div class="field">
                  <label for="setting-max-ttl">Maximum token TTL · minutes</label>
                  <input class="input" id="setting-max-ttl" type="number" min="1" max="1440" step="1" value="${esc(settings.max_token_ttl_minutes)}" ${manage ? "" : "disabled"}>
                  <span class="hint">Hard cap for all agents, including per-agent limits.</span>
                </div>
              </div>
              ${
                manage
                  ? `<div class="settings-form-actions">
                       <span class="foot-note">Takes effect on new requests and newly issued tokens.</span>
                       <button class="btn btn-primary" type="submit" id="settings-save">${icon("check", 14)}<span>Save settings</span></button>
                     </div>`
                  : ""
              }
            </form>
          </section>

          <section class="card">
            <div class="card-head">
              <div>
                <h2 class="card-title">Teams</h2>
                <p class="card-sub">Teams group agents for ownership and policy targeting.</p>
              </div>
              <span class="badge badge-neutral">${fmtNumber(teams.length)} team${teams.length === 1 ? "" : "s"}</span>
            </div>
            <div class="team-list">
              ${
                teams.length
                  ? teams
                      .map(
                        (team) => `
                          <div class="team-item">
                            <span class="team-icon">${icon("users", 15)}</span>
                            <div class="team-meta">
                              <strong>${esc(team.name)}</strong>
                              <span>${esc(team.description || team.id)}</span>
                            </div>
                            <span class="team-count">${team.agent_count} agent${team.agent_count === 1 ? "" : "s"}</span>
                          </div>
                        `
                      )
                      .join("")
                  : '<p class="hint">No teams yet.</p>'
              }
            </div>
            ${
              manage
                ? `
                  <form class="team-add-form" id="team-add-form" autocomplete="off">
                    <div class="field">
                      <label for="team-name">Team name</label>
                      <input class="input" id="team-name" type="text" maxlength="60" placeholder="e.g. Legal" required>
                    </div>
                    <div class="field">
                      <label for="team-desc">Description</label>
                      <input class="input" id="team-desc" type="text" maxlength="300" placeholder="What this team works on">
                    </div>
                    <button class="btn btn-secondary" type="submit" id="team-add-btn">${icon("plus", 14)}<span>Add team</span></button>
                  </form>
                  <div class="form-error" id="team-form-error" style="margin-top:10px;" role="alert"></div>
                `
                : ""
            }
          </section>
        </div>

        <div class="settings-col">
          <section class="card lockdown-card ${lockdown ? "lockdown-card-active" : ""}" id="lockdown-card">
            <div class="card-head">
              <div>
                <h2 class="card-title">Emergency lockdown</h2>
                <p class="card-sub">Pause token issuance and deny every agent authorization immediately. Operators keep console and audit access.</p>
              </div>
              ${lockdown ? badge("Lockdown active", "deny", { iconName: "lock" }) : badge("Operational", "allow", { iconName: "shieldCheck" })}
            </div>
            ${
              lockdown
                ? `<div class="notice notice-danger lockdown-status" role="status">
                     <span class="notice-icon">${icon("alertTriangle", 15)}</span>
                     <div>
                       <strong>Agent traffic is paused.</strong>
                       <div>${esc(settings.lockdown_reason || "Emergency lockdown is active.")}</div>
                       <div class="lockdown-meta">Engaged${settings.lockdown_by ? ` by ${esc(settings.lockdown_by)}` : ""}${settings.lockdown_at ? ` · ${esc(settings.lockdown_at)}` : ""}</div>
                     </div>
                   </div>`
                : `<p class="lockdown-copy">Use this during an incident to stop all agent execution at once. Existing tokens remain signed, but every <code class="inline-code">/v1/authorize</code> request is denied with <code class="inline-code">workspace_locked_down</code> until you lift the lockdown.</p>`
            }
            ${
              manage
                ? `<form id="lockdown-form" autocomplete="off" novalidate>
                     <div class="form-error" id="lockdown-error" role="alert"></div>
                     <div class="field">
                       <label for="lockdown-reason">${lockdown ? "Unlock note (optional)" : 'Reason <span class="req">*</span>'}</label>
                       <input class="input" id="lockdown-reason" type="text" maxlength="240" placeholder="${lockdown ? "e.g. incident resolved" : "e.g. suspicious agent behavior"}">
                     </div>
                     <div class="settings-form-actions">
                       <span class="foot-note">${lockdown ? "Agent token issuance and authorization resume immediately after unlocking." : "Agents and SDKs fail closed immediately."}</span>
                       <button class="btn ${lockdown ? "btn-primary" : "btn-danger"}" type="submit" id="lockdown-submit">
                         ${icon(lockdown ? "unlock" : "lock", 14)}<span>${lockdown ? "Lift lockdown" : "Engage lockdown"}</span>
                       </button>
                     </div>
                   </form>`
                : `<div class="readonly-note">${icon("lock", 14)} <span>Only workspace administrators can change lockdown state.</span></div>`
            }
          </section>

          <section class="card">
            <div class="card-head">
              <div>
                <h2 class="card-title">Signing &amp; trust</h2>
                <p class="card-sub">Agent tokens are Ed25519-signed JWTs that downstream services can verify offline.</p>
              </div>
              <span class="stat-icon stat-icon-green">${icon("shieldCheck", 16)}</span>
            </div>
            <div class="kv-list">
              <div class="kv-row"><span class="kv-label">Signing algorithm</span><span class="kv-value">EdDSA · Ed25519</span></div>
              <div class="kv-row"><span class="kv-label">Key ID</span><span class="kv-value mono">${esc(system.key_id || "—")}</span></div>
              <div class="kv-row"><span class="kv-label">Issuer</span><span class="kv-value mono">${esc(system.issuer || "—")}</span></div>
              <div class="kv-row"><span class="kv-label">Audience</span><span class="kv-value mono">${esc(system.audience || "—")}</span></div>
              <div class="kv-row">
                <span class="kv-label">JWKS URL</span>
                <span class="kv-value mono copy-value"><span class="kv-url">${esc(system.jwks_url || "")}</span><button class="copy-mini" type="button" data-copy="${esc(system.jwks_url || "")}" data-copy-message="JWKS URL copied" aria-label="Copy JWKS URL">${icon("copy", 12)}</button></span>
              </div>
              <div class="kv-row">
                <span class="kv-label">Discovery</span>
                <span class="kv-value mono copy-value"><span class="kv-url">${esc(system.endpoints?.discovery || "")}</span><button class="copy-mini" type="button" data-copy="${esc(system.endpoints?.discovery || "")}" data-copy-message="Discovery URL copied" aria-label="Copy discovery URL">${icon("copy", 12)}</button></span>
              </div>
            </div>
            <div class="notice notice-info" style="margin-top:13px;">
              <span class="notice-icon">${icon("info", 15)}</span>
              <div>Token signatures can be checked offline via JWKS. Revocation and live policy are always enforced at <code class="inline-code">/v1/authorize</code>, and short TTLs limit exposure.</div>
            </div>
          </section>

          <section class="card">
            <div class="card-head">
              <div>
                <h2 class="card-title">Workspace at a glance</h2>
                <p class="card-sub">Current footprint of this control plane.</p>
              </div>
              ${system.demo_mode ? badge("Demo workspace", "warn") : badge("Standard workspace", "allow")}
            </div>
            <div class="counts-grid">
              <div class="count-tile"><strong>${fmtNumber(counts.agents || 0)}</strong><span>Agent identities</span></div>
              <div class="count-tile"><strong>${fmtNumber(counts.policies || 0)}</strong><span>Policies</span></div>
              <div class="count-tile"><strong>${fmtNumber(counts.approvals || 0)}</strong><span>Approval requests</span></div>
              <div class="count-tile"><strong>${fmtNumber(counts.audit_events || 0)}</strong><span>Audit events</span></div>
            </div>
            <div class="kv-list" style="margin-top:14px;">
              <div class="kv-row">
                <span class="kv-label">Health check</span>
                <span class="kv-value copy-value"><code class="mono" style="font-size:11px;">comply doctor</code><button class="copy-mini" type="button" data-copy="comply doctor" data-copy-message="Command copied" aria-label="Copy health check command">${icon("copy", 12)}</button></span>
              </div>
              <div class="kv-row">
                <span class="kv-label">Reset demo</span>
                <span class="kv-value copy-value"><code class="mono" style="font-size:11px;">comply reset --demo --yes</code><button class="copy-mini" type="button" data-copy="comply reset --demo --yes" data-copy-message="Command copied" aria-label="Copy reset command">${icon("copy", 12)}</button></span>
              </div>
              <div class="kv-row"><span class="kv-label">Control plane</span><span class="kv-value mono">Comply v${esc(system.version || "0.3.1")}</span></div>
            </div>
          </section>
        </div>
      </div>
    </div>
  `;

  container.querySelector("#settings-refresh")?.addEventListener("click", () => ctx.reload());

  const form = container.querySelector("#settings-form");
  const errorBox = container.querySelector("#settings-error");
  const saveBtn = container.querySelector("#settings-save");

  const showError = (message) => {
    errorBox.innerHTML = `${icon("alertCircle", 15)}<span>${esc(message)}</span>`;
    errorBox.classList.add("show");
    errorBox.scrollIntoView({ block: "nearest", behavior: "smooth" });
  };

  form?.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!manage) return;
    errorBox.classList.remove("show");
    const workspaceName = container.querySelector("#setting-workspace").value.trim();
    const approvalTtl = Number(container.querySelector("#setting-approval-ttl").value);
    const defaultTtl = Number(container.querySelector("#setting-default-ttl").value);
    const maxTtl = Number(container.querySelector("#setting-max-ttl").value);
    if (!workspaceName) {
      showError("Workspace name is required.");
      return;
    }
    if (![approvalTtl, defaultTtl, maxTtl].every((n) => Number.isInteger(n) && n >= 1 && n <= 1440)) {
      showError("TTL values must be whole numbers between 1 and 1440 minutes.");
      return;
    }
    if (defaultTtl > maxTtl) {
      showError("Default token TTL cannot exceed the maximum token TTL.");
      return;
    }
    saveBtn.disabled = true;
    saveBtn.innerHTML = `<span class="spinner" style="border-color:rgba(255,255,255,.35);border-top-color:#fff;"></span><span>Saving…</span>`;
    try {
      const data = await api("/api/settings", {
        method: "PUT",
        body: {
          workspace_name: workspaceName,
          approval_ttl_minutes: approvalTtl,
          default_token_ttl_minutes: defaultTtl,
          max_token_ttl_minutes: maxTtl,
        },
      });
      state.workspace.name = data.settings.workspace_name;
      ctx.setWorkspaceName?.(data.settings.workspace_name);
      toast("Workspace settings saved", "success");
      ctx.reload();
    } catch (error) {
      showError(error.message || "Could not save settings.");
      saveBtn.disabled = false;
      saveBtn.innerHTML = `${icon("check", 14)}<span>Save settings</span>`;
    }
  });

  const teamForm = container.querySelector("#team-add-form");
  const teamError = container.querySelector("#team-form-error");
  teamForm?.addEventListener("submit", async (event) => {
    event.preventDefault();
    teamError.classList.remove("show");
    const nameInput = container.querySelector("#team-name");
    const descInput = container.querySelector("#team-desc");
    const addBtn = container.querySelector("#team-add-btn");
    const name = nameInput.value.trim();
    const description = descInput.value.trim();
    if (!name) {
      teamError.innerHTML = `${icon("alertCircle", 15)}<span>Team name is required.</span>`;
      teamError.classList.add("show");
      nameInput.focus();
      return;
    }
    addBtn.disabled = true;
    addBtn.innerHTML = `<span class="spinner" style="border-color:var(--line-2);border-top-color:var(--green);"></span><span>Adding…</span>`;
    try {
      await api("/api/teams", { method: "POST", body: { name, description } });
      toast("Team created", "success", name);
      await ctx.refreshCounts({ refreshMeta: true });
      ctx.reload();
    } catch (error) {
      teamError.innerHTML = `${icon("alertCircle", 15)}<span>${esc(error.message || "Could not create team.")}</span>`;
      teamError.classList.add("show");
      addBtn.disabled = false;
      addBtn.innerHTML = `${icon("plus", 14)}<span>Add team</span>`;
    }
  });

  const lockdownForm = container.querySelector("#lockdown-form");
  lockdownForm?.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!manage) return;
    const errorBox = container.querySelector("#lockdown-error");
    const reasonInput = container.querySelector("#lockdown-reason");
    const submitBtn = container.querySelector("#lockdown-submit");
    const reason = reasonInput.value.trim();
    const showLockError = (message) => {
      errorBox.innerHTML = `${icon("alertCircle", 15)}<span>${esc(message)}</span>`;
      errorBox.classList.add("show");
    };
    errorBox.classList.remove("show");
    if (!lockdown && reason.length < 3) {
      showLockError("Enter a reason of at least 3 characters to engage lockdown.");
      reasonInput.focus();
      return;
    }
    if (!lockdown) {
      const ok = await confirmDialog({
        title: "Engage emergency lockdown?",
        message: `This immediately pauses token issuance and denies all agent authorizations in ${workspaceName}. Reason: ${reason}`,
        confirmLabel: "Engage lockdown",
        danger: true,
        requireText: "LOCKDOWN",
      });
      if (!ok) return;
    } else {
      const ok = await confirmDialog({
        title: "Lift workspace lockdown?",
        message: `Agent token issuance and authorization will resume immediately in ${workspaceName}.`,
        confirmLabel: "Lift lockdown",
      });
      if (!ok) return;
    }
    submitBtn.disabled = true;
    try {
      const data = await api("/api/settings/lockdown", {
        method: "POST",
        body: { locked: !lockdown, reason },
      });
      applyWorkspace({
        name: data.settings.workspace_name,
        lockdown: data.settings.lockdown,
        lockdown_reason: data.settings.lockdown_reason,
        lockdown_at: data.settings.lockdown_at,
      });
      toast(lockdown ? "Workspace lockdown lifted" : "Workspace lockdown engaged", lockdown ? "success" : "info");
      ctx.reload();
    } catch (error) {
      showLockError(error.message || "Could not update lockdown state.");
      submitBtn.disabled = false;
    }
  });
}
