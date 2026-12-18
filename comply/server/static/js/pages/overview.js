// Overview dashboard: key metrics, decision volume, approvals queue, recent activity, and guardrail hits.

import { api, canManage, state } from "../api.js";
import { renderDecisionChart, renderSparkline } from "../charts.js";
import { icon } from "../icons.js";
import {
  activityIconClass,
  approvalHighlights,
  avatar,
  decisionBadge,
  emptyState,
  errorState,
  esc,
  eventMeta,
  fmtNumber,
  loadingBlock,
  openAuditDetail,
  timeAgo,
} from "../ui.js";

function trendBadge(current, previous) {
  if (!previous && !current) return '<span class="trend-pill trend-flat">No change</span>';
  if (!previous) return '<span class="trend-pill trend-up">New activity</span>';
  const pct = Math.round(((current - previous) / previous) * 100);
  if (pct === 0) return '<span class="trend-pill trend-flat">No change</span>';
  const up = pct > 0;
  return `<span class="trend-pill ${up ? "trend-up" : "trend-down"}">${icon(up ? "trendingUp" : "arrowRight", 11)}${up ? "+" : ""}${pct}%</span>`;
}

function contextSummary(approval) {
  const highlights = approvalHighlights(approval.context).filter((h) => h.key !== "currency");
  if (!highlights.length) return "Review request context";
  return highlights.slice(0, 2).map((h) => `${h.label}: ${h.value}`).join(" · ");
}

export async function render(container, ctx) {
  container.innerHTML = `<div class="page">${loadingBlock("Loading overview…")}</div>`;
  let data;
  try {
    data = await api("/api/overview");
  } catch (error) {
    if (!ctx.isCurrent()) return;
    container.innerHTML = `<div class="page">${errorState(error, { title: "Could not load the overview" })}</div>`;
    return;
  }
  if (!ctx.isCurrent()) return;

  const { stats, decision_series: series, pending_approvals: pending, recent_events: events, policy_hits: hits } = data;
  const totals = series.reduce(
    (acc, day) => {
      acc.allowed += day.allowed || 0;
      acc.require_approval += day.require_approval || 0;
      acc.denied += day.denied || 0;
      acc.total += day.total || 0;
      return acc;
    },
    { allowed: 0, require_approval: 0, denied: 0, total: 0 }
  );
  const blockedPct = stats.decisions_24h > 0 ? Math.round((stats.denied_24h / stats.decisions_24h) * 100) : 0;

  const alertBanner =
    stats.pending_approvals > 0
      ? `
        <div class="alert-banner">
          <span class="alert-icon">${icon("clock", 15)}</span>
          <span><strong>${stats.pending_approvals} agent action${stats.pending_approvals === 1 ? "" : "s"}</strong> ${stats.pending_approvals === 1 ? "is" : "are"} paused and waiting for a human decision.</span>
          <a class="alert-link" href="#/approvals">Review approvals ${icon("arrowRight", 13)}</a>
        </div>
      `
      : "";

  const pendingRows = pending.length
    ? pending
        .map((approval) => {
          const agent = approval.agent || {};
          const summary = contextSummary(approval);
          return `
            <div class="pending-mini">
              <div class="pending-mini-top">
                ${avatar(agent.name || "Agent", "sm", true)}
                <div class="pending-mini-agent">
                  <strong>${esc(agent.name || "Agent")}</strong>
                  <span>${esc(agent.team_name || "—")} · ${esc(agent.environment || "")}</span>
                </div>
                <span class="pending-mini-time">${esc(timeAgo(approval.requested_at))}</span>
              </div>
              <div class="pending-mini-bottom">
                <code class="action-pill">${esc(approval.action)}</code>
                <span class="pending-mini-context">${esc(summary)}</span>
                <a class="pending-mini-cta" href="#/approvals?focus=${encodeURIComponent(approval.id)}">Review ${icon("arrowRight", 12)}</a>
              </div>
            </div>
          `;
        })
        .join("")
    : `
        <div class="empty-mini">
          <div class="empty-icon">${icon("checkCircle", 19)}</div>
          <strong>Inbox zero</strong>
          <span>No agent actions are waiting for review.</span>
        </div>
      `;

  const totalHitCount = Math.max(...hits.map((h) => h.count), 1);
  const hitRows = hits.length
    ? hits
        .map((hit) => {
          const isDeny = hit.effect === "deny";
          return `
            <div class="guardrail-row">
              <div class="guardrail-head">
                <span class="guardrail-name" title="${esc(hit.policy_name)}">${esc(hit.policy_name)}</span>
                <span class="guardrail-count">${hit.count} hit${hit.count === 1 ? "" : "s"}</span>
              </div>
              <div class="guardrail-bar-track">
                <div class="guardrail-bar-fill ${isDeny ? "guardrail-fill-deny" : "guardrail-fill-approve"}" style="width: ${Math.max(6, Math.round((hit.count / totalHitCount) * 100))}%"></div>
              </div>
            </div>
          `;
        })
        .join("")
    : `
        <div class="empty-mini">
          <div class="empty-icon">${icon("shieldCheck", 19)}</div>
          <strong>No guardrail triggers</strong>
          <span>No deny or approval rules were hit in the last 7 days.</span>
        </div>
      `;

  const eventRows = events.length
    ? events
        .map((event, index) => {
          const meta = eventMeta(event.event_type);
          const iconTone = activityIconClass(meta.tone);
          return `
            <tr class="clickable" data-event-index="${index}" tabindex="0">
              <td>
                <div class="event-cell">
                  <span class="event-icon ${iconTone}">${icon(meta.icon, 14)}</span>
                  <div class="event-cell-copy">
                    <strong>${esc(meta.label)}</strong>
                    <span>${esc(event.action || event.event_type)}</span>
                  </div>
                </div>
              </td>
              <td>
                <div class="actor-inline">
                  ${avatar(event.actor_name || "System", "sm", event.actor_type === "agent")}
                  <span>${esc(event.actor_name || "Comply")}</span>
                </div>
              </td>
              <td>${decisionBadge(event.decision)}</td>
              <td><span class="cell-sub" title="${esc(event.ts)}" style="margin-top:0; white-space:nowrap;">${esc(timeAgo(event.ts))}</span></td>
            </tr>
          `;
        })
        .join("")
    : `<tr><td colspan="4" class="table-empty">${emptyState({ iconName: "history", title: "No activity yet", text: "Authorization decisions and admin actions will appear here." })}</td></tr>`;

  container.innerHTML = `
    <div class="page">
      <div class="page-head">
        <div class="page-head-copy">
          <div class="page-eyebrow">${esc(state.workspace.name)} · Command center</div>
          <h1 class="page-title">Overview</h1>
          <p class="page-sub">Monitor agent identities, access decisions, and guardrails across your workspace in real time.</p>
        </div>
        <div class="page-actions">
          <button class="btn btn-secondary" type="button" id="overview-refresh" title="Refresh data">${icon("refresh", 15)}<span>Refresh</span></button>
          ${
            canManage()
              ? `<a class="btn btn-primary" href="#/agents?new=1">${icon("plus", 15)}<span>Register agent</span></a>`
              : `<a class="btn btn-secondary" href="#/policies">${icon("play", 14)}<span>Policy simulator</span></a>`
          }
        </div>
      </div>

      ${alertBanner}

      <section class="stats-grid" aria-label="Key metrics">
        <article class="stat-card">
          <div class="stat-top">
            <span class="stat-label">Active agents</span>
            <span class="stat-icon stat-icon-green">${icon("bot", 16)}</span>
          </div>
          <div class="stat-value-row">
            <span class="stat-value">${fmtNumber(stats.active_agents)}</span>
            <span class="stat-suffix">/ ${fmtNumber(stats.total_agents)} identities</span>
          </div>
          <div class="stat-bottom">
            <span class="stat-sub">${stats.suspended_agents} suspended · ${stats.revoked_agents} revoked</span>
          </div>
        </article>

        <article class="stat-card">
          <div class="stat-top">
            <span class="stat-label">Decisions · 24h</span>
            <span class="stat-icon stat-icon-blue">${icon("activity", 16)}</span>
          </div>
          <div class="stat-value-row">
            <span class="stat-value">${fmtNumber(stats.decisions_24h)}</span>
          </div>
          <div class="stat-bottom">
            ${trendBadge(stats.decisions_24h, stats.decisions_prev_24h)}
            <span class="stat-sub">vs prior 24h</span>
            ${renderSparkline(series.map((d) => d.total), "#4c90f0")}
          </div>
        </article>

        <article class="stat-card">
          <div class="stat-top">
            <span class="stat-label">Blocked by policy · 24h</span>
            <span class="stat-icon stat-icon-red">${icon("ban", 16)}</span>
          </div>
          <div class="stat-value-row">
            <span class="stat-value">${fmtNumber(stats.denied_24h)}</span>
          </div>
          <div class="stat-bottom">
            ${trendBadge(stats.denied_24h, stats.denied_prev_24h)}
            <span class="stat-sub">${blockedPct}% of 24h decisions</span>
            ${renderSparkline(series.map((d) => d.denied), "#e76a6e")}
          </div>
        </article>

        <article class="stat-card">
          <div class="stat-top">
            <span class="stat-label">Pending approvals</span>
            <span class="stat-icon stat-icon-amber">${icon("clipboardCheck", 16)}</span>
          </div>
          <div class="stat-value-row">
            <span class="stat-value">${fmtNumber(stats.pending_approvals)}</span>
          </div>
          <div class="stat-bottom">
            ${
              stats.pending_approvals > 0
                ? `<a class="card-link" href="#/approvals" style="padding:0;">Review queue ${icon("arrowRight", 12)}</a>`
                : '<span class="stat-sub">Nothing waiting for review</span>'
            }
            <span class="stat-sub">${stats.approval_required_24h} gated in 24h</span>
          </div>
        </article>
      </section>

      <section class="dash-grid">
        <article class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">Authorization decisions</h2>
              <p class="card-sub">Allowed, approval-gated, and blocked requests over the last seven days.</p>
            </div>
            <span class="badge badge-neutral">${icon("activity", 12)} ${fmtNumber(totals.total)} decisions</span>
          </div>
          <div class="chart-legend" aria-label="Chart legend">
            <span class="legend-item"><span class="legend-dot legend-allowed"></span>Allowed <strong>${fmtNumber(totals.allowed)}</strong></span>
            <span class="legend-item"><span class="legend-dot legend-approval"></span>Approval <strong>${fmtNumber(totals.require_approval)}</strong></span>
            <span class="legend-item"><span class="legend-dot legend-denied"></span>Denied <strong>${fmtNumber(totals.denied)}</strong></span>
          </div>
          <div class="chart-wrap">${renderDecisionChart(series)}</div>
        </article>

        <article class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">Needs a decision</h2>
              <p class="card-sub">Sensitive actions paused for a human reviewer.</p>
            </div>
            <a class="card-link" href="#/approvals">View all ${icon("arrowRight", 12)}</a>
          </div>
          <div class="pending-mini-list">${pendingRows}</div>
        </article>
      </section>

      <section class="dash-grid-2">
        <article class="card" style="padding-bottom: 8px;">
          <div class="card-head">
            <div>
              <h2 class="card-title">Recent activity</h2>
              <p class="card-sub">The latest audited actions across agents and operators.</p>
            </div>
            <a class="card-link" href="#/audit">Open audit log ${icon("arrowRight", 12)}</a>
          </div>
          <div class="table-wrap" style="margin: 0 -22px;">
            <table class="data recent-table" id="recent-activity-table">
              <thead>
                <tr><th>Event</th><th>Actor</th><th>Decision</th><th>When</th></tr>
              </thead>
              <tbody>${eventRows}</tbody>
            </table>
          </div>
        </article>

        <article class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">Top guardrails</h2>
              <p class="card-sub">Guardrail policies triggered most often this week.</p>
            </div>
            <a class="card-link" href="#/policies">Policies ${icon("arrowRight", 12)}</a>
          </div>
          <div class="guardrail-list">${hitRows}</div>
          <a class="card-foot-link" href="#/policies">Manage guardrails ${icon("arrowRight", 12)}</a>
        </article>
      </section>
    </div>
  `;

  const refreshBtn = container.querySelector("#overview-refresh");
  if (refreshBtn) {
    refreshBtn.addEventListener("click", () => ctx.reload());
  }
  const table = container.querySelector("#recent-activity-table");
  if (table) {
    const openFromRow = (row) => {
      const index = Number(row.dataset.eventIndex);
      if (Number.isInteger(index) && events[index]) openAuditDetail(events[index]);
    };
    table.addEventListener("click", (event) => {
      const row = event.target.closest("tr[data-event-index]");
      if (row) openFromRow(row);
    });
    table.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      const row = event.target.closest("tr[data-event-index]");
      if (row) {
        event.preventDefault();
        openFromRow(row);
      }
    });
  }
}
