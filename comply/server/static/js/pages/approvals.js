// Human approval inbox: rich pending cards with context, approve/deny actions, and decision history.

import { api, canApprove } from "../api.js";
import { icon } from "../icons.js";
import {
  approvalContext,
  avatar,
  badge,
  emptyState,
  envBadge,
  errorState,
  esc,
  fmtDateTime,
  formatContextValue,
  loadingBlock,
  prettyKey,
  renderJson,
  riskBadge,
  timeAgo,
  toast,
  until,
} from "../ui.js";

const TABS = [
  { key: "pending", label: "Pending" },
  { key: "approved", label: "Approved" },
  { key: "denied", label: "Denied" },
  { key: "expired", label: "Expired" },
  { key: "all", label: "All" },
];

let focusActiveTabAfterRender = false;

const CONTEXT_ORDER = [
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

function approvalStatusBadge(status) {
  if (status === "pending") return badge("Pending", "warn", { iconName: "clock" });
  if (status === "approved") return badge("Approved", "allow", { iconName: "check" });
  if (status === "denied") return badge("Denied", "deny", { iconName: "x" });
  if (status === "expired") return badge("Expired", "neutral", { dot: true });
  return badge(status, "neutral");
}

function sortedClientEntries(ctx) {
  const { client, canonical } = approvalContext(ctx);
  const keys = Object.keys(client);
  keys.sort((a, b) => {
    const ia = CONTEXT_ORDER.indexOf(a);
    const ib = CONTEXT_ORDER.indexOf(b);
    if (ia === -1 && ib === -1) return a.localeCompare(b);
    if (ia === -1) return 1;
    if (ib === -1) return -1;
    return ia - ib;
  });
  return { client, canonical, keys };
}

function contextHtml(approval) {
  const { client, canonical, keys } = sortedClientEntries(approval.context);
  const grid = keys.length
    ? `<div class="ctx-grid">${keys
        .map(
          (key) => `
            <div class="ctx-item">
              <span class="ctx-key">${esc(prettyKey(key))}</span>
              <span class="ctx-value">${formatContextValue(key, client[key])}</span>
            </div>
          `
        )
        .join("")}</div>`
    : '<p class="hint">No client-supplied context was attached. The evaluated request facts are below.</p>';
  const delegation = canonical.delegation_chain?.length
    ? `<div class="approval-meta-line"><span class="approval-delegation">${icon("link", 12)} Delegated via ${esc(canonical.delegation_chain.join(" → "))}</span></div>`
    : "";
  return `
    <div class="approval-context">
      ${grid}
      ${delegation}
      <details class="details-block">
        <summary>Evaluated context (server-verified fields included)</summary>
        <div style="padding: 0 12px 12px;">${renderJson(approval.context)}</div>
      </details>
    </div>
  `;
}

function pendingCard(approval, { focused, canReview }) {
  const agent = approval.agent || {};
  const context = approval.context || {};
  const canonical = approvalContext(context).canonical;
  const expiry = until(approval.expires_at);
  const expiringSoon = new Date(approval.expires_at).getTime() - Date.now() < 5 * 60 * 1000;
  return `
    <article class="approval-card${focused ? " focused" : ""}" data-approval-id="${esc(approval.id)}">
      <div class="approval-head">
        <div class="approval-requester">
          ${avatar(agent.name || "Agent", "md", true)}
          <div class="approval-requester-copy">
            <div class="approval-requester-name">
              <span>${esc(agent.name || "Agent")}</span>
              ${envBadge(agent.environment)}
              ${riskBadge(agent.risk_tier)}
            </div>
            <div class="approval-requester-meta">
              <span>${esc(agent.team_name || "—")}</span>
              <span>·</span>
              <span>Owner ${esc(agent.owner_name || "—")}</span>
              <span>·</span>
              <span>Requested ${esc(timeAgo(approval.requested_at))}</span>
            </div>
          </div>
        </div>
        <div class="approval-head-right">
          <span class="approval-expiry" title="Expires ${esc(fmtDateTime(approval.expires_at))}">${icon("clock", 13)} Expires ${esc(expiry)}</span>
          ${approvalStatusBadge(approval.status)}
        </div>
      </div>

      <div class="approval-request-line">
        <span><strong>${esc(agent.name || "Agent")}</strong> wants to run</span>
        <code class="action-pill">${esc(approval.action)}</code>
        <span>on</span>
        <code class="resource-code">${esc(approval.resource)}</code>
      </div>

      <div class="approval-reason">
        ${icon("shield", 15)}
        <div><strong>Policy gate:</strong> ${esc(approval.reason || "This action requires human approval.")}</div>
      </div>

      ${contextHtml(approval)}

      <div class="approval-meta-line">
        <span>Approval ID <code class="mono">${esc(approval.id)}</code></span>
        <button class="copy-chip" type="button" data-copy="${esc(approval.id)}" data-copy-message="Approval ID copied">${icon("copy", 12)}<span>Copy</span></button>
        ${canonical.weekday ? `<span>· ${esc(canonical.weekday)} ${String(canonical.hour_utc ?? "").padStart(2, "0")}:00 UTC</span>` : ""}
      </div>

      <div class="approval-action-area">
        ${
          canReview
            ? `
              <div class="approval-note-row">
                <input class="input" type="text" data-note placeholder="Add an optional note for the audit trail…" maxlength="500" aria-label="Decision note">
                <div class="approval-buttons">
                  <button class="btn btn-deny" type="button" data-deny="${esc(approval.id)}">${icon("x", 14)}<span>Deny</span></button>
                  <button class="btn btn-primary" type="button" data-approve="${esc(approval.id)}">${icon("check", 14)}<span>Approve</span></button>
                </div>
              </div>
            `
            : `<div class="readonly-note">${icon("lock", 14)} <span>You have read-only access. An administrator or approver must review this request.</span></div>`
        }
      </div>
    </article>
  `;
}

function historyTable(approvals) {
  return `
    <div class="card card-flush">
      <div class="table-wrap">
        <table class="data approvals-table">
          <thead>
            <tr>
              <th>Agent</th>
              <th>Request</th>
              <th>Status</th>
              <th>Requested</th>
              <th>Reviewed by</th>
              <th>Note</th>
            </tr>
          </thead>
          <tbody>
            ${approvals
              .map((approval) => {
                const agent = approval.agent || {};
                return `
                  <tr>
                    <td>
                      <div class="agent-cell">
                        ${avatar(agent.name || "Agent", "sm", true)}
                        <div class="agent-cell-copy">
                          <span class="cell-primary">${esc(agent.name || "Agent")}</span>
                          <span class="cell-sub">${esc(agent.team_name || "—")}</span>
                        </div>
                      </div>
                    </td>
                    <td>
                      <div class="chip-wrap">
                        <code class="action-pill">${esc(approval.action)}</code>
                      </div>
                      <span class="cell-sub cell-mono" style="margin-top:4px;">${esc(approval.resource)}</span>
                    </td>
                    <td>${approvalStatusBadge(approval.status)}</td>
                    <td>
                      <span class="cell-primary" style="font-weight:500;">${esc(timeAgo(approval.requested_at))}</span>
                      <span class="cell-sub" title="${esc(fmtDateTime(approval.requested_at))}">${esc(fmtDateTime(approval.requested_at))}</span>
                    </td>
                    <td>
                      ${
                        approval.decided_by
                          ? `<span class="cell-primary" style="font-weight:500;">${esc(approval.decided_by)}</span><span class="cell-sub">${esc(timeAgo(approval.decided_at))}</span>`
                          : '<span class="muted">—</span>'
                      }
                    </td>
                    <td>
                      <span class="reason-cell" title="${esc(approval.decision_note || "")}">${approval.decision_note ? esc(approval.decision_note) : '<span class="muted">—</span>'}</span>
                    </td>
                  </tr>
                `;
              })
              .join("")}
          </tbody>
        </table>
      </div>
    </div>
  `;
}

function emptyForTab(tab) {
  const copy = {
    pending: {
      iconName: "checkCircle",
      title: "No actions waiting for review",
      text: "When an agent hits an approval guardrail, the request lands here with its context, policy reason, and expiry.",
    },
    approved: {
      iconName: "clipboardCheck",
      title: "No approved requests yet",
      text: "Approved requests retain the reviewer, note, and timestamp in this history and in the audit log.",
    },
    denied: {
      iconName: "ban",
      title: "No denied requests",
      text: "Denied requests are kept for audit and follow-up with the requesting agent's owner.",
    },
    expired: {
      iconName: "clock",
      title: "No expired requests",
      text: "Approvals that run out their TTL without a decision are recorded as expired and never execute.",
    },
    all: {
      iconName: "clipboardCheck",
      title: "No approval requests yet",
      text: "Once an agent requests an approval-gated action, it will appear here.",
    },
  }[tab];
  return `<div class="card">${emptyState(copy)}</div>`;
}

export async function render(container, ctx) {
  container.innerHTML = `<div class="page">${loadingBlock("Loading approvals…")}</div>`;
  let approvals;
  try {
    const data = await api("/api/approvals?status=all");
    approvals = data.approvals || [];
  } catch (error) {
    if (!ctx.isCurrent()) return;
    container.innerHTML = `<div class="page">${errorState(error, { title: "Could not load approvals" })}</div>`;
    return;
  }
  if (!ctx.isCurrent()) return;

  const focusId = ctx.params.focus || "";
  let activeTab = TABS.some((t) => t.key === ctx.params.tab) ? ctx.params.tab : "pending";
  if (focusId && !ctx.params.tab) {
    const focused = approvals.find((a) => a.id === focusId);
    if (focused && focused.status !== "pending") activeTab = focused.status;
  }

  const counts = {
    pending: approvals.filter((a) => a.status === "pending").length,
    approved: approvals.filter((a) => a.status === "approved").length,
    denied: approvals.filter((a) => a.status === "denied").length,
    expired: approvals.filter((a) => a.status === "expired").length,
    all: approvals.length,
  };

  const canReview = canApprove();
  const tabsHtml = TABS.map((tab) => {
    const count = counts[tab.key];
    const active = tab.key === activeTab;
    return `
      <button class="tab${active ? " active" : ""}" type="button" role="tab" id="approval-tab-${tab.key}" aria-selected="${active}" aria-controls="approval-tabpanel" tabindex="${active ? "0" : "-1"}" data-tab="${tab.key}">
        ${tab.label}
        ${count > 0 || tab.key === "pending" ? `<span class="tab-count${tab.key === "pending" && count > 0 ? " tab-count-alert" : ""}">${count}</span>` : ""}
      </button>
    `;
  }).join("");

  let contentHtml = "";
  if (activeTab === "pending") {
    const pending = approvals.filter((a) => a.status === "pending").sort((a, b) => new Date(a.requested_at) - new Date(b.requested_at));
    contentHtml = pending.length
      ? `<div class="approval-list">${pending.map((approval) => pendingCard(approval, { focused: approval.id === focusId, canReview })).join("")}</div>`
      : emptyForTab("pending");
  } else {
    const rows = activeTab === "all" ? approvals : approvals.filter((a) => a.status === activeTab);
    contentHtml = rows.length ? historyTable(rows) : emptyForTab(activeTab);
  }

  const focusedApproval = focusId ? approvals.find((a) => a.id === focusId) : null;
  const focusBanner =
    focusId && focusedApproval && focusedApproval.status !== "pending" && activeTab === "pending"
      ? `<div class="approval-focus-banner">${icon("info", 15)} Approval <code class="mono">${esc(focusId)}</code> is already ${esc(focusedApproval.status)}. It is shown in the ${esc(focusedApproval.status)} tab.</div>`
      : "";

  container.innerHTML = `
    <div class="page">
      <div class="page-head">
        <div class="page-head-copy">
          <div class="page-eyebrow">Human in the loop</div>
          <h1 class="page-title">Approvals</h1>
          <p class="page-sub">Sensitive agent actions pause here until a reviewer approves or denies them. Approvals are single-use and bound to the agent, action, resource, and request context.</p>
        </div>
        <div class="page-actions">
          <button class="btn btn-secondary" type="button" id="approvals-refresh">${icon("refresh", 15)}<span>Refresh</span></button>
        </div>
      </div>

      <div>
        <div class="tabs" role="tablist" aria-label="Approval status">${tabsHtml}</div>
      </div>

      <div class="tab-panel" id="approval-tabpanel" role="tabpanel" aria-labelledby="approval-tab-${activeTab}" tabindex="0">
        ${focusBanner}
        ${contentHtml}
      </div>
    </div>
  `;

  container.querySelector("#approvals-refresh")?.addEventListener("click", () => ctx.reload());

  const tabButtons = Array.from(container.querySelectorAll("[data-tab]"));
  const activateTab = (button) => {
    const tab = button.dataset.tab;
    if (tab === activeTab && !focusId) return;
    const target = tab === "pending" ? "#/approvals" : `#/approvals?tab=${tab}`;
    if (window.location.hash === target) {
      ctx.reload();
    } else {
      window.location.hash = target;
    }
  };
  tabButtons.forEach((button, index) => {
    button.addEventListener("click", () => activateTab(button));
    button.addEventListener("keydown", (event) => {
      let next = null;
      if (event.key === "ArrowRight") next = tabButtons[(index + 1) % tabButtons.length];
      else if (event.key === "ArrowLeft") next = tabButtons[(index - 1 + tabButtons.length) % tabButtons.length];
      else if (event.key === "Home") next = tabButtons[0];
      else if (event.key === "End") next = tabButtons[tabButtons.length - 1];
      if (!next) return;
      event.preventDefault();
      focusActiveTabAfterRender = next.dataset.tab !== activeTab || Boolean(focusId);
      next.focus();
      activateTab(next);
    });
  });

  container.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-approve], [data-deny]");
    if (!button) return;
    const approving = button.hasAttribute("data-approve");
    const approvalId = approving ? button.dataset.approve : button.dataset.deny;
    const card = button.closest(".approval-card");
    const note = card?.querySelector("[data-note]")?.value.trim() || "";
    const allButtons = card ? card.querySelectorAll("[data-approve], [data-deny]") : [button];
    allButtons.forEach((btn) => {
      btn.disabled = true;
    });
    const originalHtml = button.innerHTML;
    button.innerHTML = `<span class="spinner" style="border-color:${approving ? "rgba(255,255,255,.35)" : "var(--line-2)"};border-top-color:${approving ? "#fff" : "var(--green)"};"></span><span>${approving ? "Approving…" : "Denying…"}</span>`;
    try {
      const data = await api(`/api/approvals/${encodeURIComponent(approvalId)}/${approving ? "approve" : "deny"}`, {
        method: "POST",
        body: { note },
      });
      const approval = data.approval;
      toast(
        approving ? "Action approved" : "Action denied",
        approving ? "success" : "info",
        `${approval.agent?.name || "Agent"} · ${approval.action}`
      );
      // Clear the focus param so the inbox returns to its normal state.
      const cleanHash = activeTab === "pending" ? "#/approvals" : `#/approvals?tab=${activeTab}`;
      window.history.replaceState(null, "", cleanHash);
      await ctx.refreshCounts({ refreshMeta: false });
      ctx.reload();
    } catch (error) {
      toast(error.message || "Could not record the decision", "error");
      allButtons.forEach((btn) => {
        btn.disabled = false;
      });
      button.innerHTML = originalHtml;
    }
  });

  if (focusId) {
    window.requestAnimationFrame(() => {
      const focusedEl = container.querySelector(".approval-card.focused");
      if (focusedEl) focusedEl.scrollIntoView({ behavior: "smooth", block: "center" });
    });
  }
  if (focusActiveTabAfterRender) {
    focusActiveTabAfterRender = false;
    container.querySelector('.tabs [role="tab"][aria-selected="true"]')?.focus();
  }
}
