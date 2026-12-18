// Comply console bootstrap: session handling, app shell, hash router, global badges, and overlays.

import { loadMeta, loadSession, logout, refreshCounts, roleLabel, state } from "./api.js";
import { icon, logoMark } from "./icons.js";
import { avatar, closeOverlay, copyText, errorState, esc, toast } from "./ui.js";
import { renderLogin } from "./pages/login.js";
import * as Overview from "./pages/overview.js";
import * as Agents from "./pages/agents.js";
import * as AgentDetail from "./pages/agent-detail.js";
import * as Policies from "./pages/policies.js";
import * as Approvals from "./pages/approvals.js";
import * as Audit from "./pages/audit.js";
import * as Roles from "./pages/roles.js";
import * as Developers from "./pages/developers.js";
import * as Settings from "./pages/settings.js";

const ROUTES = {
  overview: { title: "Overview", nav: "overview", render: Overview.render },
  agents: { title: "Agents", nav: "agents", render: Agents.render },
  policies: { title: "Policies", nav: "policies", render: Policies.render },
  approvals: { title: "Approvals", nav: "approvals", render: Approvals.render },
  audit: { title: "Audit log", nav: "audit", render: Audit.render },
  roles: { title: "Roles & access", nav: "roles", render: Roles.render },
  developers: { title: "Developers", nav: "developers", render: Developers.render },
  settings: { title: "Settings", nav: "settings", render: Settings.render },
};

const root = document.getElementById("app");
let routeSeq = 0;
let pollTimer = null;
let showingLogin = false;
let shellReady = false;
let globalsBound = false;

function safeDecode(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function parseHash() {
  const raw = window.location.hash.replace(/^#/, "") || "/overview";
  const [pathPart, queryPart = ""] = raw.split("?");
  const segments = pathPart.split("/").filter(Boolean).map(safeDecode);
  const params = Object.fromEntries(new URLSearchParams(queryPart).entries());
  return { segments, path: "/" + segments.join("/"), params };
}

function setTopbar(label, documentLabel = null) {
  const el = document.getElementById("topbar-page");
  if (el) el.textContent = label;
  document.title = `${documentLabel || label} · Comply`;
}

function setActiveNav(nav) {
  document.querySelectorAll(".nav-item[data-nav]").forEach((item) => {
    const active = item.dataset.nav === nav;
    item.classList.toggle("active", active);
    if (active) item.setAttribute("aria-current", "page");
    else item.removeAttribute("aria-current");
  });
}

function updateShellBadges() {
  const pending = Number(state.pendingCount || 0);
  const pendingText = pending > 9 ? "9+" : String(pending);
  const navBadge = document.getElementById("nav-pending-badge");
  if (navBadge) {
    navBadge.textContent = pendingText;
    navBadge.classList.toggle("hidden", pending <= 0);
  }
  const bellBadge = document.getElementById("topbar-bell-badge");
  if (bellBadge) {
    bellBadge.textContent = pendingText;
    bellBadge.classList.toggle("hidden", pending <= 0);
  }
  const bellButton = document.getElementById("topbar-bell");
  if (bellButton) {
    const bellLabel = pending > 0 ? `Pending approvals: ${pending}` : "Pending approvals";
    bellButton.setAttribute("aria-label", bellLabel);
    bellButton.setAttribute("title", bellLabel);
  }
  const agentsCount = state.meta?.agents?.length;
  const navAgents = document.getElementById("nav-agents-count");
  if (navAgents) {
    if (typeof agentsCount === "number") {
      navAgents.textContent = String(agentsCount);
      navAgents.classList.remove("hidden");
    } else {
      navAgents.classList.add("hidden");
    }
  }
}

function stopPolling() {
  if (pollTimer) {
    window.clearInterval(pollTimer);
    pollTimer = null;
  }
}

function startPolling() {
  stopPolling();
  pollTimer = window.setInterval(async () => {
    if (!state.user || document.visibilityState !== "visible") return;
    await refreshCounts();
    updateShellBadges();
  }, 20000);
}

function bindGlobalDelegation() {
  if (globalsBound) return;
  globalsBound = true;

  document.addEventListener("click", (event) => {
    const copyBtn = event.target.closest("[data-copy]");
    if (copyBtn) {
      event.preventDefault();
      const text = copyBtn.getAttribute("data-copy") || "";
      const message = copyBtn.getAttribute("data-copy-message") || "Copied to clipboard";
      copyText(text, message);
      return;
    }
    const reloadBtn = event.target.closest('[data-action="reload-page"]');
    if (reloadBtn) {
      window.location.reload();
    }
  });

  document.addEventListener("visibilitychange", async () => {
    if (document.visibilityState === "visible" && state.user) {
      await refreshCounts();
      updateShellBadges();
    }
  });
}

function renderFatal(error) {
  stopPolling();
  root.innerHTML = `
    <div class="boot-screen">
      ${logoMark(46)}
      <div class="boot-text" style="margin-top:12px;">Comply</div>
      <p style="max-width:360px;text-align:center;color:var(--text-2);font-size:13px;line-height:1.55;margin-top:6px;">
        ${esc(error?.message || "Could not reach the control plane.")}
      </p>
      <button class="btn btn-primary" type="button" id="retry-boot" style="margin-top:12px;">${icon("refresh", 15)}<span>Retry</span></button>
    </div>
  `;
  root.querySelector("#retry-boot")?.addEventListener("click", () => {
    root.innerHTML = `<div class="boot-screen">${logoMark(46)}<div class="boot-text">Comply</div><div class="boot-sub">Connecting…</div></div>`;
    boot();
  });
}

function showLogin({ expired = false } = {}) {
  stopPolling();
  closeOverlay();
  shellReady = false;
  showingLogin = true;
  setActiveNav(null);
  document.title = "Sign in · Comply";
  root.innerHTML = "";
  renderLogin(root, {
    onLogin: async () => {
      showingLogin = false;
      await startShell();
    },
  });
  if (expired) {
    toast("Your session expired. Sign in again to continue.", "info");
  }
}

async function handleLogout() {
  try {
    await logout();
  } catch {
    // ``logout`` clears local session state in its finally block.
  }
  state.oneTimeKey = null;
  showingLogin = false;
  window.history.replaceState(null, "", window.location.pathname + window.location.search);
  showLogin();
  toast("Signed out", "info");
}

function renderLockdownBanner() {
  const banner = document.getElementById("lockdown-banner");
  if (!banner) return;
  const locked = !!state.workspace?.lockdown;
  banner.classList.toggle("hidden", !locked);
  if (!locked) return;
  const reason = state.workspace.lockdown_reason || "Emergency lockdown engaged by an administrator.";
  const reasonEl = document.getElementById("lockdown-banner-reason");
  const metaEl = document.getElementById("lockdown-banner-meta");
  if (reasonEl) reasonEl.textContent = reason;
  if (metaEl) {
    const parts = [];
    if (state.workspace.lockdown_at) parts.push(`Since ${state.workspace.lockdown_at}`);
    parts.push("Token issuance and agent authorization are paused");
    metaEl.textContent = parts.join(" · ");
  }
}

function bindShellEvents() {
  const shell = root.querySelector(".app-shell");
  if (!shell) return;

  const sidebarToggle = shell.querySelector("#mobile-menu-btn");
  const setSidebar = (open) => {
    shell.classList.toggle("sidebar-open", open);
    sidebarToggle?.setAttribute("aria-expanded", open ? "true" : "false");
    sidebarToggle?.setAttribute("aria-label", open ? "Close navigation" : "Open navigation");
  };
  shell.querySelector("#logout-btn")?.addEventListener("click", handleLogout);
  sidebarToggle?.addEventListener("click", () => setSidebar(!shell.classList.contains("sidebar-open")));
  shell.querySelector("#sidebar-scrim")?.addEventListener("click", () => setSidebar(false));
  shell.querySelectorAll(".nav-item").forEach((link) => {
    link.addEventListener("click", () => setSidebar(false));
  });
  shell.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && shell.classList.contains("sidebar-open")) setSidebar(false);
  });
  shell.querySelector("#topbar-bell")?.addEventListener("click", () => {
    if (window.location.hash === "#/approvals") handleRoute();
    else window.location.hash = "#/approvals";
  });
}

async function startShell() {
  if (!state.user) {
    showLogin();
    return;
  }
  showingLogin = false;
  const user = state.user;
  const workspaceName = esc(state.workspace.name || "Comply");

  root.innerHTML = `
    <div class="app-shell sx-app">
      <header class="topbar sx-bar">
        <button class="icon-btn mobile-menu" id="mobile-menu-btn" type="button" aria-label="Open navigation" aria-expanded="false" aria-controls="primary-nav">${icon("menu", 19)}</button>
        <a class="brand" href="#/overview">
          ${logoMark(24)}
          <span class="brand-word">Comply</span>
          <span class="brand-tag">Agent IAM</span>
        </a>
        <span class="brand-by">by GreyNOC</span>
        <div class="topbar-context">
          <span class="topbar-workspace" data-workspace-name>${workspaceName}</span>
          ${icon("chevronRight", 12)}
          <strong id="topbar-page">Overview</strong>
        </div>
        <div class="topbar-right">
          <a class="topbar-link" href="#/developers" aria-label="API &amp; SDK">${icon("terminal", 15)}<span>API &amp; SDK</span></a>
          <button class="icon-btn" id="topbar-bell" type="button" title="Pending approvals" aria-label="Pending approvals">
            ${icon("bell", 18)}
            <span class="bell-dot hidden" id="topbar-bell-badge" aria-hidden="true">0</span>
          </button>
          <div class="topbar-user" title="${esc(user.email)} · ${esc(roleLabel(user.role))}">
            ${avatar(user.name, "sm")}
            <span class="topbar-username">${esc(user.name)}</span>
            <span class="topbar-role">${esc(roleLabel(user.role))}</span>
          </div>
          <button class="icon-btn" id="logout-btn" type="button" title="Sign out" aria-label="Sign out">${icon("logout", 16)}</button>
        </div>
      </header>
      <div class="shell-body">
        <aside class="sidebar" id="primary-nav" aria-label="Primary navigation">
          <div class="sidebar-top">
            <nav class="nav">
              <div class="nav-label">Monitor</div>
              <a class="nav-item" data-nav="overview" href="#/overview">${icon("grid", 16)}<span>Overview</span></a>
              <a class="nav-item" data-nav="agents" href="#/agents">${icon("bot", 16)}<span>Agents</span><span class="nav-count hidden" id="nav-agents-count"></span></a>
              <a class="nav-item" data-nav="approvals" href="#/approvals">${icon("clipboardCheck", 16)}<span>Approvals</span><span class="nav-badge hidden" id="nav-pending-badge">0</span></a>
              <a class="nav-item" data-nav="audit" href="#/audit">${icon("history", 16)}<span>Audit log</span></a>
              <div class="nav-label">Control</div>
              <a class="nav-item" data-nav="policies" href="#/policies">${icon("shield", 16)}<span>Policies</span></a>
              <a class="nav-item" data-nav="roles" href="#/roles">${icon("key", 16)}<span>Roles &amp; access</span></a>
              <a class="nav-item" data-nav="developers" href="#/developers">${icon("code", 16)}<span>Developers</span></a>
              <a class="nav-item" data-nav="settings" href="#/settings">${icon("settings", 16)}<span>Settings</span></a>
            </nav>
          </div>
          <div class="sidebar-bottom">
            <div class="system-card">
              <span class="pulse-dot"></span>
              <div>
                <strong>Control plane online</strong>
                <span>Ed25519 signed tokens</span>
              </div>
            </div>
            <div class="sidebar-mode">Agent IAM · v0.3.4</div>
          </div>
        </aside>
        <div class="sidebar-scrim" id="sidebar-scrim" aria-hidden="true"></div>
        <div class="main">
          <div class="lockdown-banner hidden" id="lockdown-banner" role="alert">
            <span class="lockdown-banner-icon">${icon("lock", 16)}</span>
            <div class="lockdown-banner-copy">
              <strong>Workspace lockdown active.</strong>
              <span id="lockdown-banner-reason"></span>
              <span class="lockdown-banner-meta" id="lockdown-banner-meta"></span>
            </div>
            <a class="lockdown-banner-link" href="#/settings">Manage lockdown ${icon("arrowRight", 13)}</a>
          </div>
          <main class="content" id="page"></main>
        </div>
      </div>
    </div>
  `;

  bindShellEvents();
  shellReady = true;
  renderLockdownBanner();

  try {
    await loadMeta();
  } catch {
    // Page-level requests will surface real errors.
  }
  updateShellBadges();
  await refreshCounts();
  updateShellBadges();
  renderLockdownBanner();
  startPolling();
  await handleRoute();
}

function renderNotFound(pageEl, pageKey) {
  pageEl.innerHTML = `
    <div class="page">
      <div class="card">
        ${errorState(new Error(`The page "/${pageKey}" does not exist in this workspace.`), { title: "Page not found" })}
      </div>
    </div>
  `;
  pageEl.querySelector(".empty-action")?.insertAdjacentHTML(
    "beforeend",
    `<a class="btn btn-primary" href="#/overview" style="margin-left:8px;">Back to overview</a>`
  );
}

async function handleRoute() {
  if (!state.user || !shellReady) return;
  const seq = ++routeSeq;
  const pageEl = document.getElementById("page");
  if (!pageEl) return;

  closeOverlay();
  let parsed = parseHash();
  if (!parsed.segments.length) {
    window.history.replaceState(null, "", "#/overview");
    parsed = parseHash();
  }
  const pageKey = parsed.segments[0];
  let routeDef;
  if (pageKey === "agents" && parsed.segments[1]) {
    routeDef = { title: "Agents", nav: "agents", render: AgentDetail.render };
  } else {
    routeDef = ROUTES[pageKey];
  }

  if (!routeDef) {
    setActiveNav(null);
    setTopbar("Not found");
    renderNotFound(pageEl, pageKey);
    return;
  }

  const ctx = {
    segments: parsed.segments,
    params: parsed.params,
    path: parsed.path,
    isCurrent: () => seq === routeSeq && !!state.user,
    navigate: (hash) => {
      if (window.location.hash === hash) handleRoute();
      else window.location.hash = hash;
    },
    reload: () => handleRoute(),
    setTopbar: (label) => {
      if (seq !== routeSeq) return;
      setTopbar(label, label === "Overview" ? null : `Agent · ${label}`);
    },
    refreshCounts: async (opts = {}) => {
      await refreshCounts(opts);
      updateShellBadges();
    },
    setWorkspaceName: (name) => {
      state.workspace.name = name;
      document.querySelectorAll("[data-workspace-name]").forEach((el) => {
        el.textContent = name;
      });
    },
  };

  setActiveNav(routeDef.nav);
  setTopbar(routeDef.title);
  try {
    await routeDef.render(pageEl, ctx);
  } catch (error) {
    if (seq !== routeSeq) return;
    console.error(error);
    pageEl.innerHTML = `<div class="page">${errorState(error, { title: "Something went wrong" })}</div>`;
  }
}

async function boot() {
  bindGlobalDelegation();
  window.addEventListener("hashchange", handleRoute);
  window.addEventListener("comply:unauthorized", async () => {
    if (showingLogin || !shellReady) return;
    // The session cookie may be gone or rotated; fetch a fresh CSRF token so
    // the rendered login form can sign in again without a full page reload.
    await loadSession().catch(() => {});
    if (showingLogin || !shellReady) return;
    showLogin({ expired: true });
  });
  window.addEventListener("comply:counts-updated", () => {
    updateShellBadges();
    renderLockdownBanner();
  });
  window.addEventListener("comply:workspace-updated", () => {
    renderLockdownBanner();
    const name = state.workspace?.name;
    if (name) document.querySelectorAll("[data-workspace-name]").forEach((el) => { el.textContent = name; });
  });

  try {
    await loadSession();
  } catch (error) {
    renderFatal(error);
    return;
  }
  if (state.user) {
    await startShell();
  } else {
    showLogin();
  }
}

boot();
