// Policies & guardrails: list cards, precedence explainer, policy form drawer, and simulator.

import { api, canManage, loadMeta } from "../api.js";
import { icon } from "../icons.js";
import {
  conditionChip,
  confirmDialog,
  describeSubject,
  effectBadge,
  emptyState,
  errorState,
  esc,
  loadingBlock,
  openDrawer,
  renderSimulationResult,
  splitList,
  timeAgo,
  toast,
} from "../ui.js";

const SIM_PRESETS = {
  small: {
    agent: "agt_finance_ops",
    action: "payments:charge",
    resource: "payments/vendor/cloudsmith",
    context: '{\n  "amount_usd": 85,\n  "currency": "USD"\n}',
  },
  large: {
    agent: "agt_finance_ops",
    action: "payments:charge",
    resource: "payments/vendor/northwind-cloud",
    context: '{\n  "amount_usd": 1250,\n  "currency": "USD"\n}',
  },
  restricted: {
    agent: "agt_atlas_analyst",
    action: "data:export",
    resource: "exports/customer-pii",
    context: '{\n  "data_classification": "restricted"\n}',
  },
  delete: {
    agent: "agt_release_captain",
    action: "deploy:delete",
    resource: "prod/legacy-db",
    context: "{}",
  },
};

function policySearchText(policy, meta) {
  return [
    policy.name,
    policy.description,
    ...(policy.actions || []),
    ...(policy.resources || []),
    describeSubject(policy, meta),
    ...(policy.conditions || []).map((c) => `${c.field} ${c.op} ${Array.isArray(c.value) ? c.value.join(" ") : c.value}`),
  ]
    .join(" ")
    .toLowerCase();
}

function policyCard(policy, meta) {
  const manage = canManage();
  const conditions = policy.conditions || [];
  const actionChips = (policy.actions || []).map((a) => `<code class="action-pill">${esc(a)}</code>`).join("");
  const resourceChips = (policy.resources || []).map((r) => `<code class="resource-code">${esc(r)}</code>`).join("");
  const conditionHtml = conditions.length
    ? conditions.map((c) => conditionChip(c)).join("")
    : '<span class="policy-subject">Always applies when action, resource, and scope match.</span>';
  return `
    <article class="policy-card${policy.enabled ? "" : " disabled"}" data-policy-id="${esc(policy.id)}">
      <div class="policy-card-top">
        <div>
          <div class="policy-card-heading">
            ${effectBadge(policy.effect)}
            <h2 class="policy-name">${esc(policy.name)}</h2>
            ${policy.builtin ? '<span class="badge badge-neutral">Built-in</span>' : '<span class="badge badge-violet">Custom</span>'}
            ${policy.enabled ? "" : '<span class="badge badge-neutral">Disabled</span>'}
          </div>
          <p class="policy-desc">${esc(policy.description || "No description provided.")}</p>
        </div>
        <div class="policy-controls">
          <button class="switch" type="button" role="switch" aria-checked="${policy.enabled ? "true" : "false"}" aria-label="${policy.enabled ? "Disable" : "Enable"} policy ${esc(policy.name)}" data-policy-toggle="${esc(policy.id)}" ${manage ? "" : "disabled"} title="${policy.enabled ? "Disable policy" : "Enable policy"}"></button>
          ${
            manage
              ? `<button class="icon-btn" type="button" data-policy-edit="${esc(policy.id)}" title="Edit policy" aria-label="Edit ${esc(policy.name)}">${icon("edit", 15)}</button>`
              : ""
          }
          ${
            manage && !policy.builtin
              ? `<button class="icon-btn" type="button" data-policy-delete="${esc(policy.id)}" title="Delete policy" aria-label="Delete ${esc(policy.name)}">${icon("trash", 15)}</button>`
              : ""
          }
        </div>
      </div>
      <div class="policy-meta">
        <div class="policy-meta-row">
          <span class="policy-meta-label">When action</span>
          <div class="policy-meta-values">${actionChips}</div>
        </div>
        <div class="policy-meta-row">
          <span class="policy-meta-label">On resource</span>
          <div class="policy-meta-values">${resourceChips}</div>
        </div>
        <div class="policy-meta-row">
          <span class="policy-meta-label">Applies to</span>
          <span class="policy-subject">${esc(describeSubject(policy, meta))}</span>
        </div>
        <div class="policy-meta-row">
          <span class="policy-meta-label">If</span>
          <div class="policy-meta-values">${conditionHtml}</div>
        </div>
      </div>
      <div class="policy-card-foot">
        <span>Priority ${esc(policy.priority)} · ${policy.effect === "allow" ? "Grants access when matched" : "Fails safe when context is missing"}</span>
        <span>Updated ${esc(timeAgo(policy.updated_at))}</span>
      </div>
    </article>
  `;
}

export async function render(container, ctx) {
  container.innerHTML = `<div class="page">${loadingBlock("Loading policies…")}</div>`;
  let policies;
  let meta;
  try {
    const [policiesData, metaData] = await Promise.all([api("/api/policies"), loadMeta(true)]);
    policies = policiesData.policies || [];
    meta = metaData;
  } catch (error) {
    if (!ctx.isCurrent()) return;
    container.innerHTML = `<div class="page">${errorState(error, { title: "Could not load policies" })}</div>`;
    return;
  }
  if (!ctx.isCurrent()) return;

  const filterState = { filter: "all", q: "" };
  const counts = {
    all: policies.length,
    guardrails: policies.filter((p) => p.effect !== "allow").length,
    allow: policies.filter((p) => p.effect === "allow").length,
  };
  const defaultAgent =
    (meta.agents || []).find((a) => a.id === "agt_finance_ops" && a.status === "active")?.id ||
    (meta.agents || []).find((a) => a.status === "active")?.id ||
    (meta.agents || [])[0]?.id ||
    "";
  const agentOptions = (meta.agents || [])
    .map(
      (agent) =>
        `<option value="${esc(agent.id)}"${agent.status !== "active" ? " disabled" : ""}${agent.id === defaultAgent ? " selected" : ""}>${esc(agent.name)} · ${esc(agent.environment)}${agent.status !== "active" ? ` (${agent.status})` : ""}</option>`
    )
    .join("");

  container.innerHTML = `
    <div class="page">
      <div class="page-head">
        <div class="page-head-copy">
          <div class="page-eyebrow">Guardrails</div>
          <h1 class="page-title">Policies</h1>
          <p class="page-sub">Guardrails run before every agent action. Roles grant entitlements, these policies enforce hard stops and human approval gates, and anything not entitled is denied by default.</p>
        </div>
        <div class="page-actions">
          <button class="btn btn-secondary" type="button" id="policies-refresh" title="Refresh">${icon("refresh", 15)}<span>Refresh</span></button>
          ${
            canManage()
              ? `<button class="btn btn-primary" type="button" id="new-policy-btn">${icon("plus", 15)}<span>New policy</span></button>`
              : ""
          }
        </div>
      </div>

      <div class="precedence-card">
        <span class="precedence-title">Evaluation order</span>
        <div class="precedence-flow">
          <span class="prec-step prec-deny">${icon("ban", 13)} Deny</span>
          <span class="prec-arrow">${icon("chevronRight", 13)}</span>
          <span class="prec-step prec-approve">${icon("clock", 13)} Require approval</span>
          <span class="prec-arrow">${icon("chevronRight", 13)}</span>
          <span class="prec-step prec-allow">${icon("check", 13)} Allow</span>
          <span class="prec-arrow">${icon("chevronRight", 13)}</span>
          <span class="prec-step prec-default">Default deny</span>
        </div>
        <span class="precedence-note">Guardrails fail safe when required context is missing.</span>
      </div>

      <div class="policies-layout">
        <div class="policy-list-col">
          <div class="policy-toolbar">
            <div class="segmented" id="policy-filter" role="group" aria-label="Filter policies">
              <button class="seg-btn active" type="button" data-filter="all">All<span class="seg-count">${counts.all}</span></button>
              <button class="seg-btn" type="button" data-filter="guardrails">Guardrails<span class="seg-count">${counts.guardrails}</span></button>
              <button class="seg-btn" type="button" data-filter="allow">Allow<span class="seg-count">${counts.allow}</span></button>
            </div>
            <div class="search-box">
              ${icon("search", 16)}
              <input class="input" id="policy-search" type="search" placeholder="Search policies, actions, fields…" aria-label="Search policies">
            </div>
          </div>
          <div class="policy-list" id="policy-list"></div>
        </div>

        <aside class="card sim-card" aria-label="Policy simulator">
          <div class="card-head">
            <div>
              <h2 class="card-title">Policy simulator</h2>
              <p class="card-sub">What-if against the live policy engine. No tools run and no audit events are written.</p>
            </div>
            <span class="badge badge-neutral">${icon("compass", 12)} Simulate</span>
          </div>
          <div class="sim-quick" aria-label="Example scenarios">
            <button class="quick-chip" type="button" data-sim-preset="small">${icon("creditCard", 12)} $85 payment</button>
            <button class="quick-chip" type="button" data-sim-preset="large">${icon("creditCard", 12)} $1,250 payment</button>
            <button class="quick-chip" type="button" data-sim-preset="restricted">${icon("database", 12)} Restricted export</button>
            <button class="quick-chip" type="button" data-sim-preset="delete">${icon("server", 12)} Prod delete</button>
          </div>
          <form class="sim-form" id="policy-sim-form">
            <div class="field">
              <label for="policy-sim-agent">Agent</label>
              <select class="select" id="policy-sim-agent">${agentOptions}</select>
            </div>
            <div class="sim-form-row">
              <div class="field">
                <label for="policy-sim-action">Action</label>
                <input class="input input-mono" id="policy-sim-action" type="text" value="payments:charge" autocomplete="off" spellcheck="false">
              </div>
              <div class="field">
                <label for="policy-sim-resource">Resource</label>
                <input class="input input-mono" id="policy-sim-resource" type="text" value="payments/vendor/northwind-cloud" autocomplete="off" spellcheck="false">
              </div>
            </div>
            <div class="field">
              <label for="policy-sim-context">Context <span class="muted" style="font-weight:400;">(JSON)</span></label>
              <textarea class="textarea textarea-mono" id="policy-sim-context" rows="4" spellcheck="false">{
  "amount_usd": 750,
  "currency": "USD"
}</textarea>
            </div>
            <button class="btn btn-dark btn-block" type="submit" id="policy-sim-submit">${icon("play", 14)}<span>Run simulation</span></button>
          </form>
          <div id="policy-sim-result"></div>
        </aside>
      </div>
    </div>
  `;

  const listEl = container.querySelector("#policy-list");
  const filterEl = container.querySelector("#policy-filter");
  const searchEl = container.querySelector("#policy-search");

  const renderList = () => {
    const q = filterState.q.trim().toLowerCase();
    const filtered = policies.filter((policy) => {
      if (filterState.filter === "guardrails" && policy.effect === "allow") return false;
      if (filterState.filter === "allow" && policy.effect !== "allow") return false;
      if (q && !policySearchText(policy, meta).includes(q)) return false;
      return true;
    });
    if (!policies.length) {
      listEl.innerHTML = emptyState({
        iconName: "shield",
        title: "No policies yet",
        text: "Add a guardrail to require approval for sensitive actions or hard-block prohibited ones.",
        actionHtml: canManage()
          ? `<button class="btn btn-primary" type="button" data-action="new-policy">${icon("plus", 15)} New policy</button>`
          : "",
      });
      return;
    }
    if (!filtered.length) {
      listEl.innerHTML = emptyState({
        iconName: "search",
        title: "No policies match",
        text: "Try a different filter or search term.",
        actionHtml: `<button class="btn btn-secondary" type="button" data-action="clear-policy-filters">Clear filters</button>`,
      });
      return;
    }
    listEl.innerHTML = filtered.map((policy) => policyCard(policy, meta)).join("");
  };

  filterEl.addEventListener("click", (event) => {
    const button = event.target.closest("[data-filter]");
    if (!button) return;
    filterState.filter = button.dataset.filter;
    filterEl.querySelectorAll(".seg-btn").forEach((btn) => btn.classList.toggle("active", btn === button));
    renderList();
  });
  searchEl.addEventListener("input", () => {
    filterState.q = searchEl.value;
    renderList();
  });

  const openNewPolicy = () => openPolicyForm({ policy: null, meta, ctx });

  container.querySelector("#new-policy-btn")?.addEventListener("click", openNewPolicy);
  container.querySelector("#policies-refresh")?.addEventListener("click", () => ctx.reload());

  listEl.addEventListener("click", async (event) => {
    const actionEl = event.target.closest("[data-action]");
    if (actionEl) {
      if (actionEl.dataset.action === "new-policy") openNewPolicy();
      if (actionEl.dataset.action === "clear-policy-filters") {
        filterState.filter = "all";
        filterState.q = "";
        searchEl.value = "";
        filterEl.querySelectorAll(".seg-btn").forEach((btn) => btn.classList.toggle("active", btn.dataset.filter === "all"));
        renderList();
      }
      return;
    }
    const toggle = event.target.closest("[data-policy-toggle]");
    if (toggle) {
      const policy = policies.find((p) => p.id === toggle.dataset.policyToggle);
      if (!policy) return;
      toggle.disabled = true;
      try {
        const data = await api(`/api/policies/${encodeURIComponent(policy.id)}`, {
          method: "PATCH",
          body: { enabled: !policy.enabled },
        });
        policy.enabled = data.policy.enabled;
        toast(`Policy ${policy.enabled ? "enabled" : "disabled"}`, "success", policy.name);
        renderList();
      } catch (error) {
        toggle.disabled = false;
        toast(error.message || "Could not update policy", "error");
      }
      return;
    }
    const editBtn = event.target.closest("[data-policy-edit]");
    if (editBtn) {
      const policy = policies.find((p) => p.id === editBtn.dataset.policyEdit);
      if (policy) openPolicyForm({ policy, meta, ctx });
      return;
    }
    const deleteBtn = event.target.closest("[data-policy-delete]");
    if (deleteBtn) {
      const policy = policies.find((p) => p.id === deleteBtn.dataset.policyDelete);
      if (!policy) return;
      const ok = await confirmDialog({
        title: `Delete "${policy.name}"?`,
        message: "The policy will be removed immediately. Existing audit events keep their recorded trace and policy names.",
        confirmLabel: "Delete policy",
        danger: true,
        iconName: "trash",
      });
      if (!ok) return;
      try {
        await api(`/api/policies/${encodeURIComponent(policy.id)}`, { method: "DELETE" });
        toast("Policy deleted", "success", policy.name);
        ctx.reload();
      } catch (error) {
        toast(error.message || "Could not delete policy", "error");
      }
    }
  });

  // Simulator
  const simForm = container.querySelector("#policy-sim-form");
  const simSubmit = container.querySelector("#policy-sim-submit");
  const simResult = container.querySelector("#policy-sim-result");
  const simAgent = container.querySelector("#policy-sim-agent");
  const simAction = container.querySelector("#policy-sim-action");
  const simResource = container.querySelector("#policy-sim-resource");
  const simContext = container.querySelector("#policy-sim-context");

  container.querySelectorAll("[data-sim-preset]").forEach((button) => {
    button.addEventListener("click", () => {
      const preset = SIM_PRESETS[button.dataset.simPreset];
      if (!preset) return;
      const exists = Array.from(simAgent.options).some((opt) => opt.value === preset.agent && !opt.disabled);
      if (exists) simAgent.value = preset.agent;
      simAction.value = preset.action;
      simResource.value = preset.resource;
      simContext.value = preset.context;
      simForm.requestSubmit();
    });
  });

  simForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const action = simAction.value.trim();
    if (!action) {
      toast("Enter an action to simulate.", "error");
      simAction.focus();
      return;
    }
    let context = {};
    const raw = simContext.value.trim();
    if (raw) {
      try {
        context = JSON.parse(raw);
      } catch {
        toast("Context must be valid JSON.", "error");
        simContext.focus();
        return;
      }
      if (context === null || Array.isArray(context) || typeof context !== "object") {
        toast("Context must be a JSON object.", "error");
        return;
      }
    }
    simSubmit.disabled = true;
    simSubmit.innerHTML = `<span class="spinner" style="border-color:rgba(255,255,255,.35);border-top-color:#fff;"></span><span>Simulating…</span>`;
    try {
      const result = await api("/api/simulate", {
        method: "POST",
        body: {
          agent_id: simAgent.value || defaultAgent,
          action,
          resource: simResource.value.trim() || "*",
          context,
        },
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

  renderList();
}

// ---------------------------------------------------------------------------
// Policy form drawer
// ---------------------------------------------------------------------------

function valueToInput(cond) {
  const value = cond?.value;
  if (Array.isArray(value)) return value.join(", ");
  if (typeof value === "boolean") return value ? "true" : "false";
  return value === null || value === undefined ? "" : String(value);
}

function fieldInfo(meta, fieldName) {
  return (meta.condition_fields || []).find((f) => f.field === fieldName) || null;
}

function valuePlaceholder(meta, fieldName, op) {
  if (op === "in" || op === "not_in") return "Comma-separated values";
  const info = fieldInfo(meta, fieldName);
  if (!info) return op === "gte" || op === "lte" || op === "gt" || op === "lt" ? "Number" : "Value";
  if (info.type === "number") return "e.g. 500";
  if (info.type === "boolean") return "true or false";
  if (info.type === "enum") return (info.values || []).join(" / ");
  return "Value";
}

function coerceConditionValue(meta, fieldName, op, raw) {
  const info = fieldInfo(meta, fieldName);
  const type = info?.type || "string";
  if (op === "in" || op === "not_in") {
    const items = String(raw)
      .split(",")
      .map((item) => item.trim())
      .filter(Boolean);
    if (!items.length) throw new Error("List conditions need at least one value.");
    return items.map((item) => {
      if (type === "number") {
        const n = Number(item);
        if (!Number.isFinite(n)) throw new Error(`"${item}" is not a number.`);
        return n;
      }
      if (type === "boolean") {
        if (["true", "1", "yes"].includes(item.toLowerCase())) return true;
        if (["false", "0", "no"].includes(item.toLowerCase())) return false;
        throw new Error(`"${item}" must be true or false.`);
      }
      return item;
    });
  }
  if (["gt", "gte", "lt", "lte"].includes(op) || type === "number") {
    const n = Number(raw);
    if (!Number.isFinite(n)) throw new Error(`"${raw}" is not a number.`);
    return n;
  }
  if (type === "boolean") {
    const lower = String(raw).trim().toLowerCase();
    if (["true", "1", "yes"].includes(lower)) return true;
    if (["false", "0", "no"].includes(lower)) return false;
    throw new Error(`"${raw}" must be true or false.`);
  }
  return String(raw).trim();
}

function subjectCheckboxes(meta, type, selected) {
  if (type === "any") {
    return '<div class="cond-empty">This policy applies to every agent, regardless of team, role, or environment.</div>';
  }
  let items = [];
  if (type === "environment") {
    items = (meta.environments || []).map((env) => ({ id: env.value, name: env.label, sub: env.value }));
  } else if (type === "team") {
    items = (meta.teams || []).map((team) => ({ id: team.id, name: team.name, sub: `${team.agent_count} agent${team.agent_count === 1 ? "" : "s"}` }));
  } else if (type === "role") {
    items = (meta.roles || []).map((role) => ({ id: role.id, name: role.name, sub: `${(role.permissions || []).length} permissions` }));
  } else if (type === "agent") {
    items = (meta.agents || []).map((agent) => ({ id: agent.id, name: agent.name, sub: `${agent.environment} · ${agent.status}` }));
  }
  if (!items.length) return '<div class="cond-empty">No options available.</div>';
  return `
    <div class="check-grid">
      ${items
        .map(
          (item) => `
            <label class="check-card">
              <input type="checkbox" name="subject_ids" value="${esc(item.id)}"${selected.has(item.id) ? " checked" : ""}>
              <span>
                <strong>${esc(item.name)}</strong>
                <span>${esc(item.sub || item.id)}</span>
              </span>
            </label>
          `
        )
        .join("")}
    </div>
  `;
}

function conditionRowHtml(cond, meta, ops) {
  const opOptions = ops
    .map((op) => `<option value="${esc(op.op)}"${cond && cond.op === op.op ? " selected" : ""}>${esc(op.label)}</option>`)
    .join("");
  const field = cond?.field || "";
  const op = cond?.op || "eq";
  return `
    <div class="cond-row">
      <input class="input input-mono" type="text" list="cond-field-options" data-cond-field placeholder="field, e.g. amount_usd" value="${esc(field)}" autocomplete="off" spellcheck="false">
      <select class="select" data-cond-op>${opOptions}</select>
      <input class="input input-mono" type="text" data-cond-value placeholder="${esc(valuePlaceholder(meta, field, op))}" value="${esc(valueToInput(cond))}" autocomplete="off" spellcheck="false">
      <button class="cond-remove" type="button" data-remove-cond aria-label="Remove condition">${icon("x", 15)}</button>
    </div>
  `;
}

export async function openPolicyForm({ policy = null, meta = null, ctx }) {
  const editing = !!policy;
  if (!meta) {
    try {
      meta = await loadMeta();
    } catch (error) {
      toast(error.message || "Could not load workspace metadata", "error");
      return;
    }
  }

  const fieldList = (meta.condition_fields || [])
    .map((f) => `<option value="${esc(f.field)}">${esc(f.label)}${f.hint ? ` — ${esc(f.hint)}` : ""}</option>`)
    .join("");
  const ops = meta.condition_ops || [];
  const subjectTypes = meta.subject_types || [];
  const subjectTypeOptions = subjectTypes
    .map((t) => `<option value="${esc(t.value)}"${(policy?.subject_type || "any") === t.value ? " selected" : ""}>${esc(t.label)}</option>`)
    .join("");
  let selectedSubjects = new Set(policy?.subject_ids || []);
  let enabled = policy ? !!policy.enabled : true;
  const currentEffect = policy?.effect || "require_approval";

  const effectOption = (value, label, desc, iconClass) => `
    <label class="effect-option effect-opt-${value}">
      <input type="radio" name="effect" value="${value}"${currentEffect === value ? " checked" : ""}>
      <span class="effect-option-icon">${icon(iconClass, 15)}</span>
      <strong>${label}</strong>
      <span>${desc}</span>
    </label>
  `;

  const body = `
    <form id="policy-form" autocomplete="off">
      <div class="form-error" id="policy-form-error" role="alert"></div>

      <div class="form-section">
        <div class="form-section-head">
          <div class="form-section-title">Policy</div>
          <div class="form-section-desc">Name the rule and choose what happens when it matches.</div>
        </div>
        <div class="form-grid">
          <div class="field field-full">
            <label for="policy-name">Name <span class="req">*</span></label>
            <input class="input" id="policy-name" name="name" type="text" required maxlength="120" placeholder="e.g. Vendor payments over $1,000 need approval" value="${esc(policy?.name || "")}" data-autofocus>
          </div>
          <div class="field field-full">
            <label for="policy-description">Description</label>
            <textarea class="textarea" id="policy-description" name="description" maxlength="600" rows="2" placeholder="Explain the intent so reviewers understand why this guardrail exists.">${esc(policy?.description || "")}</textarea>
          </div>
          <div class="field field-full">
            <span class="field-label">Effect <span class="req">*</span></span>
            <div class="effect-option-grid">
              ${effectOption("allow", "Allow", "Grants an entitlement when scope and conditions match.", "check")}
              ${effectOption("require_approval", "Require approval", "Pauses the action for a human reviewer.", "clock")}
              ${effectOption("deny", "Deny", "Always blocks. Overrides approvals and allows.", "ban")}
            </div>
            <span class="hint">Precedence: Deny beats approval, approval beats allow, and no entitlement means default deny.</span>
          </div>
        </div>
      </div>

      <div class="form-section">
        <div class="form-section-head">
          <div class="form-section-title">Scope</div>
          <div class="form-section-desc">Match by action, resource, and who the agent is. Use <code class="inline-code">*</code> as a wildcard.</div>
        </div>
        <div class="form-grid">
          <div class="field">
            <label for="policy-actions">Action patterns <span class="req">*</span></label>
            <input class="input input-mono" id="policy-actions" name="actions" type="text" required placeholder="payments:charge, deploy:*" value="${esc((policy?.actions || []).join(", "))}">
            <span class="hint">Comma-separated. Use <code class="inline-code">resource:action</code>, <code class="inline-code">deploy:*</code>, <code class="inline-code">*:read</code>, or <code class="inline-code">*</code>.</span>
          </div>
          <div class="field">
            <label for="policy-resources">Resource patterns <span class="req">*</span></label>
            <input class="input input-mono" id="policy-resources" name="resources" type="text" placeholder="* or prod/*" value="${esc((policy?.resources || ["*"]).join(", "))}">
            <span class="hint">Comma-separated resource patterns, e.g. <code class="inline-code">prod/*</code>, <code class="inline-code">reports/q4/*</code>.</span>
          </div>
          <div class="field field-full">
            <label for="policy-subject-type">Applies to</label>
            <select class="select" id="policy-subject-type" name="subject_type">${subjectTypeOptions}</select>
          </div>
          <div class="field field-full">
            <div class="subject-picker" id="policy-subject-values">
              ${subjectCheckboxes(meta, policy?.subject_type || "any", selectedSubjects)}
            </div>
          </div>
        </div>
      </div>

      <div class="form-section">
        <div class="form-section-head">
          <div class="form-section-title">Conditions</div>
          <div class="form-section-desc">All conditions must match. For deny and approval guardrails, missing required context fails safe.</div>
        </div>
        <div class="cond-builder" id="policy-conditions">
          ${(policy?.conditions || []).map((c) => conditionRowHtml(c, meta, ops)).join("")}
        </div>
        <div class="cond-empty" id="cond-empty"${policy?.conditions?.length ? ' style="display:none;"' : ""}>No conditions — this policy always applies when action, resource, and subject match.</div>
        <div class="cond-add-row">
          <button class="btn btn-secondary btn-sm" type="button" id="add-condition-btn">${icon("plus", 13)}<span>Add condition</span></button>
          <span class="hint">Fields like <code class="inline-code">env</code>, <code class="inline-code">weekday</code>, and <code class="inline-code">risk_tier</code> are verified by Comply.</span>
        </div>
      </div>

      <div class="form-section">
        <div class="form-section-head">
          <div class="form-section-title">Activation</div>
        </div>
        <div class="switch-row">
          <div class="switch-copy">
            <strong>Policy enabled</strong>
            <span>Disabled policies are skipped during evaluation but remain in the workspace.</span>
          </div>
          <button class="switch" type="button" id="policy-enabled" role="switch" aria-checked="${enabled ? "true" : "false"}" aria-label="Policy enabled"></button>
        </div>
        <div class="form-grid">
          <div class="field">
            <label for="policy-priority">Priority</label>
            <input class="input" id="policy-priority" type="number" min="1" max="1000" step="1" value="${esc(policy?.priority ?? 100)}">
            <span class="hint">Lower numbers are evaluated first. Precedence between effects never changes.</span>
          </div>
        </div>
      </div>
    </form>
    <datalist id="cond-field-options">${fieldList}</datalist>
  `;

  const footer = `
    <span class="foot-note">${editing ? "Changes apply to the next authorization request." : "Policies apply immediately once saved."}</span>
    <button class="btn btn-secondary" type="button" data-overlay-close>Cancel</button>
    <button class="btn btn-primary" type="submit" form="policy-form" id="policy-form-submit">${editing ? "Save policy" : "Create policy"}</button>
  `;

  openDrawer({
    title: editing ? `Edit policy` : "New policy",
    subtitle: editing ? policy.name : "Define a guardrail or a scoped allow rule. Precedence is enforced by the engine.",
    body,
    footer,
    size: "lg",
    onMount: (panel, { close }) => {
      const form = panel.querySelector("#policy-form");
      const errorBox = panel.querySelector("#policy-form-error");
      const submitBtn = panel.querySelector("#policy-form-submit");
      const subjectTypeSelect = panel.querySelector("#policy-subject-type");
      const subjectValues = panel.querySelector("#policy-subject-values");
      const conditionsEl = panel.querySelector("#policy-conditions");
      const condEmpty = panel.querySelector("#cond-empty");
      const enabledSwitch = panel.querySelector("#policy-enabled");

      const showError = (message) => {
        errorBox.innerHTML = `${icon("alertCircle", 15)}<span>${esc(message)}</span>`;
        errorBox.classList.add("show");
        errorBox.scrollIntoView({ block: "nearest", behavior: "smooth" });
      };

      const syncConditionEmpty = () => {
        condEmpty.style.display = conditionsEl.querySelector(".cond-row") ? "none" : "";
      };

      const refreshPlaceholder = (row) => {
        const field = row.querySelector("[data-cond-field]").value.trim().toLowerCase();
        const op = row.querySelector("[data-cond-op]").value;
        row.querySelector("[data-cond-value]").placeholder = valuePlaceholder(meta, field, op);
      };

      subjectValues.addEventListener("change", (event) => {
        if (event.target.name !== "subject_ids") return;
        const id = event.target.value;
        if (event.target.checked) selectedSubjects.add(id);
        else selectedSubjects.delete(id);
      });

      subjectTypeSelect.addEventListener("change", () => {
        selectedSubjects = new Set();
        subjectValues.innerHTML = subjectCheckboxes(meta, subjectTypeSelect.value, selectedSubjects);
      });

      panel.querySelector("#add-condition-btn").addEventListener("click", () => {
        conditionsEl.insertAdjacentHTML("beforeend", conditionRowHtml(null, meta, ops));
        syncConditionEmpty();
        const rows = conditionsEl.querySelectorAll(".cond-row");
        rows[rows.length - 1].querySelector("[data-cond-field]").focus();
      });

      conditionsEl.addEventListener("click", (event) => {
        const remove = event.target.closest("[data-remove-cond]");
        if (!remove) return;
        remove.closest(".cond-row").remove();
        syncConditionEmpty();
      });
      conditionsEl.addEventListener("change", (event) => {
        const row = event.target.closest(".cond-row");
        if (row) refreshPlaceholder(row);
      });
      conditionsEl.addEventListener("input", (event) => {
        if (event.target.matches("[data-cond-field]")) {
          const row = event.target.closest(".cond-row");
          if (row) refreshPlaceholder(row);
        }
      });

      enabledSwitch.addEventListener("click", () => {
        enabled = !enabled;
        enabledSwitch.setAttribute("aria-checked", enabled ? "true" : "false");
      });

      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        errorBox.classList.remove("show");
        try {
          const name = panel.querySelector("#policy-name").value.trim();
          const description = panel.querySelector("#policy-description").value.trim();
          const effect = form.querySelector('input[name="effect"]:checked')?.value;
          const actions = splitList(panel.querySelector("#policy-actions").value);
          const resources = splitList(panel.querySelector("#policy-resources").value);
          const subjectType = subjectTypeSelect.value;
          const subjectIds = subjectType === "any" ? [] : Array.from(form.querySelectorAll('input[name="subject_ids"]:checked')).map((el) => el.value);
          const priority = Number(panel.querySelector("#policy-priority").value);

          if (!name) throw new Error("Give the policy a name.");
          if (!effect) throw new Error("Choose an effect.");
          if (!actions.length) throw new Error("Enter at least one action pattern.");
          if (subjectType !== "any" && !subjectIds.length) throw new Error("Select at least one subject for this policy scope.");
          if (!Number.isInteger(priority) || priority < 1 || priority > 1000) throw new Error("Priority must be a whole number between 1 and 1000.");

          const conditions = [];
          for (const row of conditionsEl.querySelectorAll(".cond-row")) {
            const field = row.querySelector("[data-cond-field]").value.trim().toLowerCase();
            const op = row.querySelector("[data-cond-op]").value;
            const rawValue = row.querySelector("[data-cond-value]").value.trim();
            if (!field) throw new Error("Every condition needs a field. Remove empty rows or fill them in.");
            if (!/^[a-z_][a-z0-9_]*$/.test(field)) throw new Error(`Condition field "${field}" must be snake_case.`);
            if (!rawValue) throw new Error(`Enter a value for the "${field}" condition.`);
            conditions.push({ field, op, value: coerceConditionValue(meta, field, op, rawValue) });
          }

          const payload = {
            name,
            description,
            effect,
            actions,
            resources: resources.length ? resources : ["*"],
            subject_type: subjectType,
            subject_ids: subjectIds,
            conditions,
            enabled,
            priority,
          };

          submitBtn.disabled = true;
          submitBtn.innerHTML = `<span class="spinner" style="border-color:rgba(255,255,255,.35);border-top-color:#fff;"></span><span>Saving…</span>`;
          if (editing) {
            await api(`/api/policies/${encodeURIComponent(policy.id)}`, { method: "PATCH", body: payload });
            toast("Policy updated", "success", name);
          } else {
            await api("/api/policies", { method: "POST", body: payload });
            toast("Policy created", "success", name);
          }
          close("saved");
          ctx?.reload?.();
        } catch (error) {
          showError(error.message || "Could not save policy.");
          submitBtn.disabled = false;
          submitBtn.innerHTML = editing ? "Save policy" : "Create policy";
        }
      });
    },
  });
}
