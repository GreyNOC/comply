// Shared UI primitives: formatting, badges, toasts, overlays, trace rendering, and the audit detail drawer.

import { icon, logoMark } from "./icons.js";

// ---------------------------------------------------------------------------
// Basics
// ---------------------------------------------------------------------------

export function esc(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function fmtNumber(value) {
  const n = Number(value || 0);
  return new Intl.NumberFormat("en-US").format(Number.isFinite(n) ? n : 0);
}

export function pluralize(count, singular, plural = `${singular}s`) {
  return `${fmtNumber(count)} ${Number(count) === 1 ? singular : plural}`;
}

export function initials(name) {
  const parts = String(name || "").trim().split(/\s+/).filter(Boolean);
  if (!parts.length) return "?";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}

const AVATAR_TONES = 6;
function avatarTone(name) {
  let hash = 0;
  for (const ch of String(name || "?")) hash = (hash * 31 + ch.charCodeAt(0)) >>> 0;
  return hash % AVATAR_TONES;
}

export function avatar(name, size = "md", square = false) {
  return `<span class="avatar avatar-${size} avatar-c${avatarTone(name)}${square ? " avatar-square" : ""}" aria-hidden="true">${esc(initials(name))}</span>`;
}

export function fmtDate(ts) {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric", timeZone: "UTC" });
}

export function fmtDateTime(ts) {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return "—";
  const parts = new Intl.DateTimeFormat("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
    timeZone: "UTC",
  }).formatToParts(d);
  const get = (t) => parts.find((p) => p.type === t)?.value || "";
  return `${get("month")} ${get("day")}, ${get("year")} · ${get("hour")}:${get("minute")} UTC`;
}

export function fmtAuditTime(ts) {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return "—";
  const now = new Date();
  const parts = new Intl.DateTimeFormat("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
    timeZone: "UTC",
  }).formatToParts(d);
  const get = (t) => parts.find((p) => p.type === t)?.value || "";
  const year = d.getUTCFullYear() === now.getUTCFullYear() ? "" : `, ${get("year")}`;
  return `${get("month")} ${get("day")}${year} · ${get("hour")}:${get("minute")} UTC`;
}

export function timeAgo(ts) {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return "—";
  const diff = Math.floor((Date.now() - d.getTime()) / 1000);
  if (diff < 0) return until(ts);
  if (diff < 45) return "just now";
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  if (diff < 86400 * 7) return `${Math.floor(diff / 86400)}d ago`;
  return fmtDate(ts);
}

export function until(ts) {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return "—";
  const diff = Math.floor((d.getTime() - Date.now()) / 1000);
  if (diff <= 0) return "expired";
  if (diff < 60) return "in <1m";
  if (diff < 3600) return `in ${Math.floor(diff / 60)}m`;
  if (diff < 86400) return `in ${Math.floor(diff / 3600)}h`;
  return `in ${Math.floor(diff / 86400)}d`;
}

export function fmtDuration(seconds) {
  const s = Number(seconds || 0);
  if (s < 60) return `${s}s`;
  if (s < 3600) {
    const m = s / 60;
    return `${Number.isInteger(m) ? m : m.toFixed(1)} min`;
  }
  if (s % 3600 === 0) return `${s / 3600} hr`;
  return `${Math.floor(s / 3600)}h ${Math.round((s % 3600) / 60)}m`;
}

export function splitList(value) {
  return String(value || "")
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

// ---------------------------------------------------------------------------
// Badges & chips
// ---------------------------------------------------------------------------

export function badge(text, kind = "neutral", { dot = false, iconName = null } = {}) {
  return `<span class="badge badge-${kind}">${dot ? '<span class="badge-dot"></span>' : ""}${iconName ? icon(iconName, 12) : ""}${esc(text)}</span>`;
}

const DECISION_META = {
  allow: { label: "Allowed", kind: "allow", iconName: "check" },
  deny: { label: "Denied", kind: "deny", iconName: "ban" },
  require_approval: { label: "Approval required", kind: "warn", iconName: "clock" },
};

export function decisionBadge(decision) {
  const meta = DECISION_META[decision] || { label: decision || "Unknown", kind: "neutral", iconName: "info" };
  return badge(meta.label, meta.kind, { iconName: meta.iconName });
}

const STATUS_KIND = { active: "allow", suspended: "warn", revoked: "deny" };
const STATUS_LABEL = { active: "Active", suspended: "Suspended", revoked: "Revoked" };

export function statusKind(status) {
  return STATUS_KIND[status] || "neutral";
}

export function statusBadge(status) {
  return badge(STATUS_LABEL[status] || status || "Unknown", STATUS_KIND[status] || "neutral", { dot: true });
}

const RISK_KIND = { low: "neutral", medium: "info", high: "warn", critical: "deny" };
export function riskBadge(tier) {
  const label = String(tier || "medium");
  return badge(label.charAt(0).toUpperCase() + label.slice(1), RISK_KIND[label] || "neutral");
}

const ENV_LABEL = { production: "Production", staging: "Staging", development: "Development" };
const ENV_KIND = { production: "ink", staging: "warn", development: "info" };
export function envBadge(env) {
  return badge(ENV_LABEL[env] || env || "—", ENV_KIND[env] || "neutral");
}

const EFFECT_META = {
  allow: { label: "Allow", kind: "allow", iconName: "check" },
  require_approval: { label: "Require approval", kind: "warn", iconName: "clock" },
  deny: { label: "Deny", kind: "deny", iconName: "ban" },
};

export function effectMeta(effect) {
  return EFFECT_META[effect] || { label: effect || "Policy", kind: "neutral", iconName: "shield" };
}

export function effectBadge(effect) {
  const meta = effectMeta(effect);
  return badge(meta.label, meta.kind, { iconName: meta.iconName });
}

const ROLE_KIND = { admin: "violet", approver: "info", viewer: "neutral" };
const ROLE_LABEL = { admin: "Admin", approver: "Approver", viewer: "Viewer" };
export function roleBadge(role) {
  return badge(ROLE_LABEL[role] || role || "Member", ROLE_KIND[role] || "neutral");
}

export function actionPill(action) {
  if (!action) return '<span class="muted">—</span>';
  return `<code class="action-pill">${esc(action)}</code>`;
}

const DECISION_TEXT = {
  allow: "Allowed",
  deny: "Denied",
  require_approval: "Approval required",
  approved: "Approved",
  denied: "Denied",
  pending: "Pending",
  expired: "Expired",
  success: "Completed",
  error: "Failed",
  created: "Created",
  updated: "Updated",
  deleted: "Deleted",
  rotated: "Rotated",
  suspended: "Suspended",
  resumed: "Resumed",
  revoked: "Revoked",
  initialized: "Initialized",
  success_login: "Signed in",
};

export function auditDecisionKind(decision) {
  switch (String(decision || "").toLowerCase()) {
    case "allow":
    case "approved":
    case "success":
    case "created":
    case "updated":
    case "rotated":
    case "resumed":
    case "initialized":
      return "allow";
    case "deny":
    case "denied":
    case "error":
    case "revoked":
      return "deny";
    case "require_approval":
    case "pending":
    case "suspended":
    case "expired":
      return "warn";
    case "deleted":
      return "neutral";
    default:
      return "neutral";
  }
}

export function auditDecisionBadge(decision, eventType = "") {
  if (eventType === "user.login") return badge("Signed in", "neutral", { dot: true });
  if (eventType === "user.logout") return badge("Signed out", "neutral", { dot: true });
  const key = String(decision || "").toLowerCase();
  const label = DECISION_TEXT[key] || (eventType ? eventType.split(".").pop() : "Event");
  return badge(label, auditDecisionKind(key), { dot: true });
}

const EVENT_META = {
  "authz.allow": { label: "Authorization", icon: "shieldCheck", tone: "allow" },
  "authz.deny": { label: "Authorization blocked", icon: "shield", tone: "deny" },
  "authz.require_approval": { label: "Approval gate", icon: "clock", tone: "warn" },
  "token.issued": { label: "Token issued", icon: "key", tone: "info" },
  "token.delegated": { label: "Token delegated", icon: "link", tone: "violet" },
  "execution.completed": { label: "Tool executed", icon: "zap", tone: "allow" },
  "execution.failed": { label: "Tool failed", icon: "alertTriangle", tone: "deny" },
  "approval.approved": { label: "Approval granted", icon: "clipboardCheck", tone: "allow" },
  "approval.denied": { label: "Approval denied", icon: "xCircle", tone: "deny" },
  "agent.created": { label: "Agent registered", icon: "bot", tone: "info" },
  "agent.updated": { label: "Agent updated", icon: "edit", tone: "neutral" },
  "agent.suspended": { label: "Agent suspended", icon: "pause", tone: "warn" },
  "agent.resumed": { label: "Agent resumed", icon: "play", tone: "allow" },
  "agent.revoked": { label: "Agent revoked", icon: "ban", tone: "deny" },
  "agent.key_rotated": { label: "API key rotated", icon: "refresh", tone: "warn" },
  "policy.created": { label: "Policy created", icon: "shield", tone: "info" },
  "policy.updated": { label: "Policy updated", icon: "shield", tone: "neutral" },
  "policy.deleted": { label: "Policy deleted", icon: "trash", tone: "neutral" },
  "role.created": { label: "Role created", icon: "key", tone: "info" },
  "role.updated": { label: "Role updated", icon: "key", tone: "neutral" },
  "role.deleted": { label: "Role deleted", icon: "trash", tone: "neutral" },
  "team.created": { label: "Team created", icon: "users", tone: "info" },
  "settings.updated": { label: "Settings updated", icon: "settings", tone: "neutral" },
  "user.created": { label: "Operator added", icon: "user", tone: "info" },
  "user.login": { label: "Operator signed in", icon: "user", tone: "neutral" },
  "user.logout": { label: "Operator signed out", icon: "logout", tone: "neutral" },
  "workspace.initialized": { label: "Workspace initialized", icon: "sparkles", tone: "info" },
};

export function eventMeta(eventType) {
  return EVENT_META[eventType] || { label: eventType || "Event", icon: "activity", tone: "neutral" };
}

// ---------------------------------------------------------------------------
// Toasts & clipboard
// ---------------------------------------------------------------------------

const TOAST_ICON = { success: "checkCircle", error: "alertCircle", warn: "alertTriangle", info: "info" };

export function toast(message, type = "success", title = "") {
  const root = document.getElementById("toast-root");
  if (!root) return;
  const el = document.createElement("div");
  el.className = `toast toast-${type}`;
  el.setAttribute("role", type === "error" ? "alert" : "status");
  el.innerHTML = `
    <span class="toast-icon">${icon(TOAST_ICON[type] || "info", 18)}</span>
    <div class="toast-copy">
      ${title ? `<strong>${esc(title)}</strong>` : ""}
      <span>${esc(message)}</span>
    </div>
    <button class="toast-close" type="button" aria-label="Dismiss notification">${icon("x", 14)}</button>
  `;
  const remove = () => {
    el.classList.add("toast-out");
    window.setTimeout(() => el.remove(), 200);
  };
  el.querySelector(".toast-close").addEventListener("click", remove);
  root.appendChild(el);
  window.setTimeout(remove, 4600);
}

export async function copyText(text, message = "Copied to clipboard") {
  let ok = false;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      ok = true;
    }
  } catch {
    ok = false;
  }
  if (!ok) {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      ok = document.execCommand("copy");
      ta.remove();
    } catch {
      ok = false;
    }
  }
  if (ok) toast(message, "success");
  else toast("Could not copy automatically. Select the text and copy manually.", "error");
  return ok;
}

// ---------------------------------------------------------------------------
// Empty / error / code blocks
// ---------------------------------------------------------------------------

export function emptyState({ iconName = "inbox", title, text = "", actionHtml = "", tone = "neutral" }) {
  return `
    <div class="empty-state empty-${tone}">
      <div class="empty-icon">${icon(iconName, 24)}</div>
      <h2 class="empty-title">${esc(title)}</h2>
      ${text ? `<p class="empty-text">${esc(text)}</p>` : ""}
      ${actionHtml ? `<div class="empty-action">${actionHtml}</div>` : ""}
    </div>
  `;
}

export function errorState(error, { title = "Something went wrong" } = {}) {
  const message = error?.message || "An unexpected error occurred.";
  return emptyState({
    iconName: "alertTriangle",
    title,
    text: message,
    tone: "danger",
    actionHtml: `<button class="btn btn-secondary" type="button" data-action="reload-page">Reload</button>`,
  });
}

export function loadingBlock(label = "Loading…") {
  return `<div class="loading-block"><span class="spinner"></span><span>${esc(label)}</span></div>`;
}

export function renderJson(value) {
  if (value === null || value === undefined) return '<span class="muted">No data recorded.</span>';
  let text;
  try {
    text = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  } catch {
    text = String(value);
  }
  return `<pre class="code-json">${esc(text)}</pre>`;
}

export function codeBlock({ code, title = "", language = "", copy = true }) {
  return `
    <div class="code-card">
      <div class="code-head">
        <div class="code-head-left">
          <span class="code-dots" aria-hidden="true"><i></i><i></i><i></i></span>
          ${title ? `<span class="code-title">${esc(title)}</span>` : ""}
          ${language ? `<span class="code-lang">${esc(language)}</span>` : ""}
        </div>
        ${copy ? `<button class="code-copy" type="button" data-copy="${esc(code)}" data-copy-message="Code copied">${icon("copy", 13)}<span>Copy</span></button>` : ""}
      </div>
      <pre class="code-pre"><code>${esc(code)}</code></pre>
    </div>
  `;
}

// ---------------------------------------------------------------------------
// Policy & context formatting
// ---------------------------------------------------------------------------

const OP_SYMBOL = {
  eq: "=",
  neq: "≠",
  in: "in",
  not_in: "not in",
  gte: "≥",
  lte: "≤",
  gt: ">",
  lt: "<",
  contains: "contains",
  starts_with: "starts with",
};

export function conditionText(cond) {
  if (!cond) return "";
  const field = cond.field || "field";
  const op = OP_SYMBOL[cond.op] || cond.op || "?";
  let value = cond.value;
  if (Array.isArray(value)) value = `[${value.join(", ")}]`;
  else if (typeof value === "boolean") value = value ? "true" : "false";
  else if (value === null || value === undefined) value = "—";
  return `${field} ${op} ${value}`;
}

export function conditionChip(cond) {
  return `<code class="cond-chip">${esc(conditionText(cond))}</code>`;
}

export function describeSubject(policy, meta) {
  const type = policy.subject_type || "any";
  const ids = policy.subject_ids || [];
  if (type === "any") return "Any agent";
  if (type === "environment") return `Environment: ${ids.join(", ") || "—"}`;
  if (type === "team") {
    const map = new Map((meta?.teams || []).map((t) => [t.id, t.name]));
    return `Teams: ${ids.map((id) => map.get(id) || id).join(", ")}`;
  }
  if (type === "role") {
    const map = new Map((meta?.roles || []).map((r) => [r.id, r.name]));
    return `Roles: ${ids.map((id) => map.get(id) || id).join(", ")}`;
  }
  if (type === "agent") {
    const map = new Map((meta?.agents || []).map((a) => [a.id, a.name]));
    return `Agents: ${ids.map((id) => map.get(id) || id).join(", ")}`;
  }
  return `${type}: ${ids.join(", ")}`;
}

export function prettyKey(key) {
  return String(key || "")
    .replaceAll("_", " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

const CANONICAL_CONTEXT_KEYS = new Set([
  "agent_id",
  "agent_name",
  "env",
  "environment",
  "team_id",
  "team",
  "risk_tier",
  "weekday",
  "hour_utc",
  "after_hours",
  "source",
  "evaluated_at",
  "delegation_chain",
  "delegated_by",
]);

export function activityIconClass(tone) {
  return `tone-${["allow", "deny", "warn", "info", "violet", "neutral"].includes(tone) ? tone : "neutral"}`;
}

export function approvalContext(ctx) {
  const client = {};
  const canonical = {};
  for (const [key, value] of Object.entries(ctx || {})) {
    if (CANONICAL_CONTEXT_KEYS.has(key)) canonical[key] = value;
    else client[key] = value;
  }
  return { client, canonical };
}

const HIGHLIGHT_KEYS = [
  "amount_usd",
  "currency",
  "vendor",
  "invoice_id",
  "order_id",
  "customer",
  "reason",
  "data_classification",
  "external_domain",
  "recipient_domain",
  "recipient",
  "po_number",
];

const HIGHLIGHT_LABELS = {
  amount_usd: "Amount",
  currency: "Currency",
  vendor: "Vendor",
  invoice_id: "Invoice",
  order_id: "Order",
  customer: "Customer",
  reason: "Reason",
  data_classification: "Classification",
  external_domain: "External domain",
  recipient_domain: "Recipient domain",
  recipient: "Recipient",
  po_number: "PO",
};

function highlightText(key, value) {
  if (value === null || value === undefined) return null;
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (typeof value === "number") {
    if (key.includes("amount") || key.includes("usd")) {
      return new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", maximumFractionDigits: 2 }).format(value);
    }
    return fmtNumber(value);
  }
  if (Array.isArray(value)) return value.join(", ");
  if (typeof value === "object") return JSON.stringify(value);
  const text = String(value);
  return text.length > 44 ? `${text.slice(0, 41)}…` : text;
}

export function approvalHighlights(ctx) {
  const { client } = approvalContext(ctx);
  const keys = Object.keys(client);
  if (!keys.length) return [];
  const ordered = [
    ...HIGHLIGHT_KEYS.filter((key) => key in client),
    ...keys.filter((key) => !HIGHLIGHT_KEYS.includes(key)),
  ];
  const out = [];
  for (const key of ordered) {
    const value = highlightText(key, client[key]);
    if (value === null || value === "") continue;
    out.push({ key, label: HIGHLIGHT_LABELS[key] || prettyKey(key), value });
    if (out.length >= 3) break;
  }
  return out;
}

export function formatContextValue(key, value) {
  if (value === null || value === undefined) return '<span class="muted">—</span>';
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (Array.isArray(value)) return esc(value.join(", "));
  if (typeof value === "number") {
    if (String(key).includes("amount") || String(key).includes("usd")) {
      return esc(new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", maximumFractionDigits: 2 }).format(value));
    }
    return esc(fmtNumber(value));
  }
  if (typeof value === "object") return `<code class="inline-json">${esc(JSON.stringify(value))}</code>`;
  const text = String(value);
  if (key === "data_classification" || key === "risk_tier" || key === "vendor_risk") {
    const kind = ["restricted", "pii", "critical", "high"].includes(text) ? "warn" : "neutral";
    if (key === "data_classification") return badge(text, kind);
  }
  return esc(text);
}

// ---------------------------------------------------------------------------
// Trace rendering
// ---------------------------------------------------------------------------

function traceTone(status) {
  const s = String(status || "").toLowerCase();
  if (["pass", "allow", "allowed", "clear", "completed", "success"].includes(s)) return "ok";
  if (["fail", "deny", "denied", "blocked", "error"].includes(s)) return "bad";
  if (["required", "approval_required", "require_approval", "warn", "pending"].includes(s)) return "warn";
  return "neutral";
}

function traceIcon(tone, stepName) {
  if (tone === "ok") return icon("check", 13);
  if (tone === "bad") return icon("x", 13);
  if (tone === "warn") return icon("clock", 13);
  if (stepName === "decision") return icon("flag", 13);
  return icon("minus", 13);
}

function renderGuardrailEvaluations(evaluations) {
  const list = Array.isArray(evaluations) ? evaluations : [];
  const relevant = list.filter((e) => e.action_match && e.resource_match && e.subject_match);
  if (!relevant.length) return "";
  const rows = relevant
    .map((e) => {
      const matchedLabel = e.matched
        ? e.effect === "allow"
          ? "Granted"
          : e.effect === "deny"
            ? "Blocked"
            : "Needs approval"
        : "Condition not met";
      const tone = e.matched ? (e.effect === "allow" ? "allow" : e.effect === "deny" ? "deny" : "warn") : "neutral";
      const conds = (e.conditions || [])
        .map(
          (c) =>
            `<span class="eval-cond">${esc(conditionText(c))} <em class="eval-${esc(c.result)}">${esc(c.result)}</em></span>`
        )
        .join("");
      return `
        <div class="eval-row">
          <div class="eval-row-head">
            ${effectBadge(e.effect)}
            <span class="eval-name">${esc(e.policy_name || e.policy_id || "Policy")}</span>
            ${badge(matchedLabel, tone)}
            ${e.fail_safe ? badge("Failed safe", "warn") : ""}
          </div>
          ${conds ? `<div class="eval-conds">${conds}</div>` : ""}
        </div>
      `;
    })
    .join("");
  const skipped = list.length - relevant.length;
  return `
    <div class="trace-evals">
      ${rows}
      ${skipped > 0 ? `<div class="eval-skipped">${skipped} other polic${skipped === 1 ? "y" : "ies"} did not target this request.</div>` : ""}
    </div>
  `;
}

export function renderTrace(trace) {
  if (!trace) return "";
  const steps = Array.isArray(trace) ? trace : trace.steps || [];
  if (!steps.length) return "";
  let delegation = "";
  if (trace && Array.isArray(trace.delegation) && trace.delegation.length) {
    const chain = trace.delegation.map((a) => esc(a.agent_name || a.sub || "agent")).join(" → ");
    delegation = `<div class="trace-delegation">${icon("link", 13)}<span>Delegated via ${chain}</span></div>`;
  }
  const rows = steps
    .map((step) => {
      const tone = traceTone(step.status);
      let extras = "";
      if (step.step === "entitlement" && Array.isArray(step.matched_grants) && step.matched_grants.length) {
        extras += `<div class="trace-chips">${step.matched_grants
          .map(
            (g) =>
              `<span class="trace-chip"><code>${esc(g.pattern || "")}</code>${g.sources?.length ? `<span>${esc(g.sources.join(", "))}</span>` : ""}</span>`
          )
          .join("")}</div>`;
      }
      if (step.step === "guardrails") {
        extras += renderGuardrailEvaluations(step.evaluations);
      }
      if (step.approval_id) {
        extras += `<div class="trace-id"><span>Approval</span><code>${esc(step.approval_id)}</code></div>`;
      }
      return `
        <div class="trace-step">
          <span class="trace-dot trace-dot-${tone}">${traceIcon(tone, step.step)}</span>
          <div class="trace-body">
            <div class="trace-head">
              <strong>${esc(step.label || step.step || "Step")}</strong>
              ${step.fail_safe ? badge("Failed safe", "warn") : ""}
            </div>
            <div class="trace-detail">${esc(step.detail || "")}</div>
            ${extras}
          </div>
        </div>
      `;
    })
    .join("");
  return `<div class="trace">${delegation}${rows}</div>`;
}

const SIM_META = {
  allow: { label: "Allowed", kind: "allow", iconName: "checkCircle" },
  deny: { label: "Denied", kind: "deny", iconName: "ban" },
  require_approval: { label: "Approval required", kind: "warn", iconName: "clock" },
};

export function renderSimulationResult(result) {
  const meta = SIM_META[result.decision] || { label: result.decision || "Decision", kind: "neutral", iconName: "info" };
  const ctx = result.context || {};
  return `
    <div class="sim-result sim-${meta.kind}">
      <div class="sim-result-head">
        <span class="sim-result-icon">${icon(meta.iconName, 22)}</span>
        <div>
          <div class="sim-result-kicker">Simulation result · no audit event written</div>
          <div class="sim-result-title">${esc(meta.label)}</div>
        </div>
        <span class="sim-code mono">${esc(result.code || "")}</span>
      </div>
      <p class="sim-reason">${esc(result.reason || "")}</p>
      <div class="sim-target">
        <span class="sim-target-label">Request</span>
        <code class="action-pill">${esc(result.action || "")}</code>
        <span class="muted">on</span>
        <code class="resource-code">${esc(result.resource || "*")}</code>
      </div>
      ${result.trace?.delegation ? `<div class="sim-note">${icon("link", 13)} This request includes a delegation chain.</div>` : ""}
      <div class="sim-trace-title">Decision trace</div>
      ${renderTrace(result.trace)}
      <details class="details-block">
        <summary>Evaluated context &amp; available token scopes</summary>
        <div class="details-grid">
          <div>
            <div class="mini-label">Evaluated context</div>
            ${renderJson(ctx)}
          </div>
          <div>
            <div class="mini-label">Token scopes used for simulation</div>
            <div class="chip-wrap">${(result.token_scopes || []).map((s) => `<code class="perm-chip">${esc(s)}</code>`).join("") || '<span class="muted">No scopes</span>'}</div>
          </div>
        </div>
      </details>
    </div>
  `;
}

// ---------------------------------------------------------------------------
// Overlays: drawers, modals, confirm dialog
// ---------------------------------------------------------------------------

let overlayState = null;

export function closeOverlay() {
  if (overlayState?.close) overlayState.close("dismiss");
}

function mountOverlay({ variant, size = "md", title, subtitle, body = "", footer = "", onMount, onClose, dismissible = true, labelledBy }) {
  if (overlayState?.close) overlayState.close("dismiss");
  const root = document.getElementById("overlay-root");
  const lastFocus = document.activeElement;
  const titleId = labelledBy || "overlay-title";
  const panelClass = variant === "drawer" ? `drawer drawer-${size}` : `modal modal-${size}`;
  const headHtml = `
    <div class="overlay-head">
      <div class="overlay-head-copy">
        <h2 id="${titleId}" class="overlay-title">${esc(title || "")}</h2>
        ${subtitle ? `<p class="overlay-sub">${esc(subtitle)}</p>` : ""}
      </div>
      ${dismissible ? `<button class="icon-btn overlay-close" type="button" data-overlay-close aria-label="Close">${icon("x", 18)}</button>` : ""}
    </div>
  `;
  root.innerHTML = `
    <div class="overlay-backdrop" data-overlay-backdrop>
      <div class="${panelClass}" role="dialog" aria-modal="true" aria-labelledby="${titleId}" tabindex="-1">
        ${headHtml}
        <div class="overlay-body">${body}</div>
        ${footer ? `<div class="overlay-foot">${footer}</div>` : ""}
      </div>
    </div>
  `;
  document.body.classList.add("overlay-open");
  const appRoot = document.getElementById("app");
  if (appRoot) appRoot.setAttribute("inert", "");
  const backdrop = root.querySelector("[data-overlay-backdrop]");
  const panel = root.querySelector(`.${variant}`);
  let closed = false;

  const close = (reason = "dismiss") => {
    if (closed) return;
    if (reason === "dismiss" && !dismissible) return;
    closed = true;
    document.removeEventListener("keydown", onKeydown, true);
    root.innerHTML = "";
    document.body.classList.remove("overlay-open");
    if (appRoot) appRoot.removeAttribute("inert");
    overlayState = null;
    if (lastFocus && typeof lastFocus.focus === "function" && document.contains(lastFocus)) {
      lastFocus.focus({ preventScroll: true });
    }
    if (onClose) onClose(reason);
  };

  const onKeydown = (event) => {
    if (event.key === "Escape") {
      event.preventDefault();
      close("dismiss");
      return;
    }
    if (event.key === "Tab") {
      const focusable = Array.from(
        panel.querySelectorAll(
          'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])'
        )
      ).filter((el) => el.offsetParent !== null);
      if (!focusable.length) {
        event.preventDefault();
        panel.focus();
        return;
      }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const active = document.activeElement;
      if (!panel.contains(active) || active === panel) {
        event.preventDefault();
        (event.shiftKey ? last : first).focus();
        return;
      }
      if (event.shiftKey && active === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && active === last) {
        event.preventDefault();
        first.focus();
      }
    }
  };

  document.addEventListener("keydown", onKeydown, true);
  backdrop.addEventListener("mousedown", (event) => {
    if (event.target === backdrop) close("dismiss");
  });
  root.querySelectorAll("[data-overlay-close]").forEach((btn) => {
    btn.addEventListener("click", () => close("dismiss"));
  });
  overlayState = { close, panel };

  // Focus synchronously so an eager user (or automation) who starts typing
  // immediately never has focus stolen by a deferred animation callback.
  const auto =
    panel.querySelector("[data-autofocus]") ||
    panel.querySelector("input:not([type=hidden]):not([disabled]), select:not([disabled]), textarea:not([disabled])") ||
    panel.querySelector("[data-overlay-close]") ||
    panel;
  auto.focus({ preventScroll: true });
  window.requestAnimationFrame(() => {
    panel.classList.add("is-open");
  });

  if (onMount) onMount(panel, { close });
  return { panel, close };
}

export function openDrawer({ title, subtitle, body, footer = "", size = "md", onMount, onClose }) {
  return mountOverlay({ variant: "drawer", size, title, subtitle, body, footer, onMount, onClose });
}

export function openModal({ title, subtitle, body, footer = "", size = "md", onMount, onClose, dismissible = true }) {
  return mountOverlay({ variant: "modal", size, title, subtitle, body, footer, onMount, onClose, dismissible });
}

export function confirmDialog({
  title,
  message,
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  danger = false,
  iconName = null,
  requireText = "",
}) {
  return new Promise((resolve) => {
    let resolved = false;
    const finish = (value) => {
      if (resolved) return;
      resolved = true;
      resolve(value);
    };
    const iconTile = iconName || (danger ? "alertTriangle" : "info");
    const body = `
      <div class="confirm-body">
        <div class="confirm-icon ${danger ? "confirm-danger" : ""}">${icon(iconTile, 22)}</div>
        <p class="confirm-message">${esc(message)}</p>
        ${
          requireText
            ? `<div class="field confirm-field">
                 <label for="confirm-require-input">Type <code>${esc(requireText)}</code> to confirm</label>
                 <input id="confirm-require-input" class="input" type="text" autocomplete="off" spellcheck="false" data-autofocus>
               </div>`
            : ""
        }
      </div>
    `;
    const footer = `
      <button class="btn btn-secondary" type="button" data-confirm-cancel>${esc(cancelLabel)}</button>
      <button class="btn ${danger ? "btn-danger" : "btn-primary"}" type="button" data-confirm-ok ${requireText ? "disabled" : ""}>${esc(confirmLabel)}</button>
    `;
    const { panel, close } = openModal({
      title,
      body,
      footer,
      size: "sm",
      dismissible: true,
      onClose: () => finish(false),
      onMount: (node) => {
        const okBtn = node.querySelector("[data-confirm-ok]");
        const cancelBtn = node.querySelector("[data-confirm-cancel]");
        const input = node.querySelector("#confirm-require-input");
        cancelBtn.addEventListener("click", () => close("dismiss"));
        if (input) {
          input.addEventListener("input", () => {
            okBtn.disabled = input.value.trim() !== requireText;
          });
          input.addEventListener("keydown", (event) => {
            if (event.key === "Enter" && !okBtn.disabled) {
              event.preventDefault();
              okBtn.click();
            }
          });
        }
        okBtn.addEventListener("click", () => {
          if (okBtn.disabled) return;
          finish(true);
          close("confirm");
        });
      },
    });
    panel.classList.add("confirm-modal");
  });
}

// ---------------------------------------------------------------------------
// Audit event detail
// ---------------------------------------------------------------------------

function detailRow(label, valueHtml) {
  return `<div class="detail-row"><dt>${esc(label)}</dt><dd>${valueHtml}</dd></div>`;
}

export function openAuditDetail(event) {
  const meta = eventMeta(event.event_type);
  const trace = event.trace;
  const agentLink =
    event.agent_id && String(event.agent_id).startsWith("agt_")
      ? `<a class="inline-link" href="#/agents/${encodeURIComponent(event.agent_id)}" data-overlay-close>${esc(event.agent_id)} ${icon("arrowUpRight", 12)}</a>`
      : `<span class="muted">—</span>`;
  const actorHtml =
    event.actor_type === "human"
      ? `${avatar(event.actor_name || "Operator", "sm")}<span>${esc(event.actor_name || "Operator")}</span>`
      : event.actor_type === "agent"
        ? `${avatar(event.actor_name || "Agent", "sm", true)}<span>${esc(event.actor_name || "Agent")}</span>`
        : `<span class="system-chip">${logoMark(18)}<span>${esc(event.actor_name || "Comply")}</span></span>`;

  const body = `
    <div class="audit-detail">
      <div class="audit-summary audit-summary-${meta.tone}">
        <span class="audit-summary-icon">${icon(meta.icon, 20)}</span>
        <div class="audit-summary-copy">
          <div class="audit-summary-top">
            <strong>${esc(meta.label)}</strong>
            ${auditDecisionBadge(event.decision, event.event_type)}
          </div>
          <p>${esc(event.reason || "No additional detail.")}</p>
        </div>
      </div>

      <dl class="detail-grid">
        ${detailRow("Timestamp", `<span>${esc(fmtDateTime(event.ts))}</span> <span class="muted">· ${esc(timeAgo(event.ts))}</span>`)}
        ${detailRow("Event ID", `<code class="mono">#${esc(event.id)}</code>`)}
        ${detailRow("Event type", `<code class="mono">${esc(event.event_type)}</code>`)}
        ${detailRow("Actor", `<span class="inline-actor">${actorHtml}</span><span class="muted"> · ${esc(event.actor_type)}</span>`)}
        ${detailRow("Agent", agentLink)}
        ${detailRow("Action", actionPill(event.action))}
        ${detailRow("Resource", event.resource ? `<code class="resource-code">${esc(event.resource)}</code>` : '<span class="muted">—</span>')}
        ${detailRow(
          "Request ID",
          event.request_id
            ? `<span class="copy-inline"><code class="mono">${esc(event.request_id)}</code><button class="copy-mini" type="button" data-copy="${esc(event.request_id)}" aria-label="Copy request ID">${icon("copy", 12)}</button></span>`
            : '<span class="muted">—</span>'
        )}
      </dl>

      ${
        trace
          ? `<section class="detail-section">
               <h3 class="detail-section-title">Decision trace</h3>
               ${renderTrace(trace)}
             </section>`
          : ""
      }

      <section class="detail-section">
        <h3 class="detail-section-title">Recorded context</h3>
        ${renderJson(event.context)}
      </section>

      <section class="detail-section">
        <h3 class="detail-section-title">Chain integrity</h3>
        <div class="hash-box">
          <div class="hash-row">
            <span class="hash-label">Event hash</span>
            <code class="hash-value">${esc(event.hash || "")}</code>
            <button class="copy-mini" type="button" data-copy="${esc(event.hash || "")}" aria-label="Copy event hash">${icon("copy", 12)}</button>
          </div>
          <div class="hash-row">
            <span class="hash-label">Previous hash</span>
            <code class="hash-value">${esc(event.previous_hash || "")}</code>
            <button class="copy-mini" type="button" data-copy="${esc(event.previous_hash || "")}" aria-label="Copy previous hash">${icon("copy", 12)}</button>
          </div>
        </div>
        <p class="hash-note">Each event commits to the hash of the event before it. Changing any field breaks verification of the chain from this point forward.</p>
      </section>
    </div>
  `;

  openDrawer({
    title: "Audit event",
    subtitle: `${event.event_type || "event"} · ${fmtAuditTime(event.ts)}`,
    body,
    size: "lg",
  });
}
