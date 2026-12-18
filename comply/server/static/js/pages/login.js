// Login screen — split hero + operator sign-in with demo account prefill.

import { login, state } from "../api.js";
import { icon, logoMark } from "../icons.js";
import { avatar, esc, roleBadge } from "../ui.js";

export function renderLogin(root, { onLogin }) {
  const workspaceName = state.workspace?.name || "Comply";
  const lockdown = Boolean(state.workspace?.lockdown);
  const lockdownNotice = lockdown
    ? `<div class="notice notice-danger login-lockdown-note" role="status">
         <span class="notice-icon">${icon("lock", 15)}</span>
         <div>
           <strong>Workspace lockdown active.</strong> Agent token issuance and authorization are paused.${state.workspace?.lockdown_reason ? ` ${esc(state.workspace.lockdown_reason)}.` : ""}
           Operators can sign in to review audit activity and lift lockdown in Settings.
         </div>
       </div>`
    : "";
  const demoAccounts = state.demoAccounts || [];

  const demoBox =
    demoAccounts.length > 0
      ? `
        <div class="login-demo">
          <div class="demo-head">
            <strong>Demo workspace access</strong>
            <span>Click to prefill</span>
          </div>
          <div class="demo-list">
            ${demoAccounts
              .map(
                (account, index) => `
                  <button type="button" class="demo-account" data-demo-index="${index}" title="${esc(account.title || "")}">
                    ${avatar(account.name, "sm")}
                    <span class="demo-account-main">
                      <strong>${esc(account.name)}</strong>
                      <span>${esc(account.email)}</span>
                    </span>
                    <span class="demo-account-side">
                      ${roleBadge(account.role)}
                      <span class="demo-use">Use</span>
                    </span>
                  </button>
                `
              )
              .join("")}
          </div>
          <div class="demo-note">Seeded for local evaluation only. Run <code class="inline-code">comply init</code> for a clean workspace.</div>
        </div>
      `
      : "";

  root.innerHTML = `
    <div class="login-view">
      <header class="login-bar sx-bar">
        <a class="login-brand" href="/" aria-label="Comply">
          ${logoMark(24)}
          <span class="brand-word">Comply</span>
          <span class="brand-tag">Agent IAM</span>
        </a>
        <span class="brand-by">by GreyNOC</span>
        <div class="login-bar-right">
          <span class="login-bar-meta">Identity &amp; access for AI agents</span>
        </div>
      </header>
      <div class="login-body">
        <section class="login-hero" aria-label="About Comply">
          <div class="login-hero-inner">
            <div class="login-badge"><span class="pulse-dot"></span>Agent IAM · Control plane</div>
            <h1 class="login-hero-title">Give every AI agent an identity <em>you can trust.</em></h1>
            <p class="login-hero-sub">
              Comply gives autonomous agents short-lived credentials, least-privilege scopes,
              and policy guardrails — so your teams can ship faster without losing control of what AI actually does.
            </p>
            <div class="login-features">
              <div class="login-feature">
                <span class="login-feature-icon">${icon("key", 15)}</span>
                <div><strong>Short-lived Ed25519 credentials</strong><span>API keys never travel to tools; agents exchange them for scoped, expiring tokens.</span></div>
              </div>
              <div class="login-feature">
                <span class="login-feature-icon">${icon("shieldCheck", 15)}</span>
                <div><strong>Deny-by-default policy guardrails</strong><span>Roles grant entitlements. Hard stops and human approvals sit on top.</span></div>
              </div>
              <div class="login-feature">
                <span class="login-feature-icon">${icon("history", 15)}</span>
                <div><strong>Tamper-evident audit trail</strong><span>Every identity, token, decision, approval, and execution is hash-chained.</span></div>
              </div>
            </div>

            <div class="login-mock" aria-hidden="true">
              <div class="login-mock-head">
                <span class="login-mock-title"><span class="login-mock-dots"><i></i><i></i><i></i></span>Live authorization stream</span>
                <span class="login-mock-live"><i></i>Enforcing</span>
              </div>
              <div class="login-mock-row">
                <span class="login-mock-agent">${icon("bot", 14)}</span>
                <span class="login-mock-copy"><strong>Research Scout</strong><span>web:search · web/search</span></span>
                <span class="login-mock-pill allow">Allowed</span>
              </div>
              <div class="login-mock-row">
                <span class="login-mock-agent">${icon("bot", 14)}</span>
                <span class="login-mock-copy"><strong>Finance Ops</strong><span>payments:charge · $1,250</span></span>
                <span class="login-mock-pill warn">Approval</span>
              </div>
              <div class="login-mock-row">
                <span class="login-mock-agent">${icon("bot", 14)}</span>
                <span class="login-mock-copy"><strong>Atlas Analyst</strong><span>data:export · restricted</span></span>
                <span class="login-mock-pill deny">Blocked</span>
              </div>
            </div>

            <div class="login-precedence">
              <span class="prec-chip">${icon("ban", 11)} Deny</span>
              <span class="prec-arrow">${icon("chevronRight", 12)}</span>
              <span class="prec-chip">${icon("clock", 11)} Approval</span>
              <span class="prec-arrow">${icon("chevronRight", 12)}</span>
              <span class="prec-chip">${icon("check", 11)} Allow</span>
              <span class="prec-arrow">${icon("chevronRight", 12)}</span>
              <span class="prec-chip">Default deny</span>
            </div>
          </div>
        </section>

        <section class="login-panel" aria-label="Sign in">
          <div class="login-panel-inner">
            <div class="login-kicker">Operator access</div>
            <h1 class="login-title">Sign in to your workspace</h1>
            <p class="login-sub">Continue to <strong>${esc(workspaceName)}</strong> to manage agent identities, policies, and approvals.</p>

            ${lockdownNotice}

            <div class="login-error" id="login-error" role="alert"></div>

            <form class="login-form" id="login-form" novalidate>
              <div class="field">
                <label for="login-email">Work email</label>
                <input class="input" id="login-email" name="email" type="email" autocomplete="username" placeholder="you@company.com" required>
              </div>
              <div class="field">
                <label for="login-password">Password</label>
                <div class="password-wrap">
                  <input class="input" id="login-password" name="password" type="password" autocomplete="current-password" placeholder="Enter your password" required>
                  <button class="password-toggle" id="password-toggle" type="button" aria-label="Show password">${icon("eye", 16)}</button>
                </div>
              </div>
              <button class="btn btn-primary btn-block login-submit" id="login-submit" type="submit">
                <span>Sign in</span>${icon("arrowRight", 16)}
              </button>
            </form>

            ${demoBox}

            <div class="login-foot">
              <span>Comply v0.3.0</span>
              <span>${demoAccounts.length ? "Local demo workspace" : "Protected control plane"}</span>
            </div>
          </div>
        </section>
      </div>
    </div>
  `;

  const form = root.querySelector("#login-form");
  const emailInput = root.querySelector("#login-email");
  const passwordInput = root.querySelector("#login-password");
  const submitBtn = root.querySelector("#login-submit");
  const errorBox = root.querySelector("#login-error");
  const toggleBtn = root.querySelector("#password-toggle");

  const showError = (message) => {
    errorBox.innerHTML = `${icon("alertCircle", 16)}<span>${esc(message)}</span>`;
    errorBox.classList.add("show");
  };
  const hideError = () => {
    errorBox.classList.remove("show");
    errorBox.innerHTML = "";
  };
  const setLoading = (loading) => {
    submitBtn.disabled = loading;
    submitBtn.innerHTML = loading
      ? `<span class="spinner" style="border-color: rgba(255,255,255,.35); border-top-color: #fff;"></span><span>Signing in…</span>`
      : `<span>Sign in</span>${icon("arrowRight", 16)}`;
  };

  toggleBtn.addEventListener("click", () => {
    const showing = passwordInput.type === "text";
    passwordInput.type = showing ? "password" : "text";
    toggleBtn.innerHTML = icon(showing ? "eye" : "eyeOff", 16);
    toggleBtn.setAttribute("aria-label", showing ? "Show password" : "Hide password");
    passwordInput.focus();
  });

  root.querySelectorAll("[data-demo-index]").forEach((button) => {
    button.addEventListener("click", () => {
      const account = demoAccounts[Number(button.dataset.demoIndex)];
      if (!account) return;
      emailInput.value = account.email;
      passwordInput.value = account.password;
      hideError();
      root.querySelectorAll(".demo-account").forEach((el) => el.classList.remove("selected"));
      button.classList.add("selected");
      submitBtn.focus();
    });
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    hideError();
    const email = emailInput.value.trim();
    const password = passwordInput.value;
    if (!email || !password) {
      showError("Enter your email and password to continue.");
      (!email ? emailInput : passwordInput).focus();
      return;
    }
    setLoading(true);
    try {
      await login(email, password);
      await onLogin();
    } catch (error) {
      showError(error?.message || "Sign-in failed. Try again.");
      setLoading(false);
      passwordInput.focus();
      passwordInput.select();
    }
  });

  window.setTimeout(() => {
    if (demoAccounts.length && !emailInput.value) {
      emailInput.focus();
    } else {
      emailInput.focus();
    }
  }, 60);
}
