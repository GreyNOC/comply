// Developer quickstart: integration snippets, endpoint reference, and the decision lifecycle.

import { api } from "../api.js";
import { icon } from "../icons.js";
import { badge, codeBlock, errorState, esc, loadingBlock } from "../ui.js";

const ENDPOINTS = [
  ["POST", "/v1/auth/token", "X-Comply-Key", "Exchange an agent API key for a short-lived EdDSA token (15 min default)."],
  ["POST", "/v1/auth/delegate", "Bearer + iam:delegate", "Issue a narrower, shorter token for the same agent or another active agent."],
  ["POST", "/v1/authorize", "Bearer", "Evaluate policies and return allow, deny, or require_approval with a full trace."],
  ["GET", "/v1/approvals/{approval_id}", "Bearer", "Poll a pending approval while a human reviewer decides."],
  ["POST", "/v1/executions", "Bearer", "Record the outcome and duration of an allowed tool execution."],
  ["GET", "/v1/me", "Bearer", "Inspect the authenticated agent, token claims, and entitlements."],
  ["GET", "/.well-known/jwks.json", "Public", "Ed25519 public key for downstream services to verify tokens offline."],
  ["POST", "/api/simulate", "Console session", "What-if evaluation against the live engine with no side effects or audit events."],
];

export async function render(container, ctx) {
  container.innerHTML = `<div class="page">${loadingBlock("Loading developer tools…")}</div>`;
  let payload;
  try {
    payload = await api("/api/settings");
  } catch (error) {
    if (!ctx.isCurrent()) return;
    container.innerHTML = `<div class="page">${errorState(error, { title: "Could not load developer settings" })}</div>`;
    return;
  }
  if (!ctx.isCurrent()) return;

  const base = (payload.system.public_url || window.location.origin).replace(/\/$/, "");
  const jwksUrl = payload.system.jwks_url || `${base}/.well-known/jwks.json`;

  const pythonSnippet = `import os
from comply import Comply, ApprovalTimeout, PolicyDenied

comply = Comply(
    base_url="${base}",
    api_key=os.environ["COMPLY_API_KEY"],
)

@comply.tool(
    "payments:charge",
    resource="payments/vendor/{vendor_id}",
    wait_for_approval=True,
    approval_timeout=300,
    on_approval_required=lambda e: print("Waiting for review:", e.approval_url),
)
def charge_vendor(vendor_id: str, amount_usd: float, currency: str = "USD"):
    # Scalar arguments are auto-captured as policy context, so amount_usd=1250
    # triggers the high-value payment guardrail before this body runs.
    return gateway.charge(vendor_id, amount_usd, currency)

try:
    charge_vendor("northwind-cloud", 1250)
except PolicyDenied as e:
    print("Blocked by Comply:", e.reason)
except ApprovalTimeout:
    print("No reviewer responded in time; the charge did not run.")
`;

  const curlSnippet = `# 1) Exchange the agent API key for a short-lived Ed25519 token
curl -s -X POST "${base}/v1/auth/token" \\
  -H "X-Comply-Key: $COMPLY_AGENT_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"ttl_seconds": 300, "purpose": "vendor payment"}'

# 2) Ask Comply before executing the tool
curl -s -X POST "${base}/v1/authorize" \\
  -H "Authorization: Bearer $COMPLY_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{
    "action": "payments:charge",
    "resource": "payments/vendor/northwind-cloud",
    "context": {"amount_usd": 1250, "currency": "USD"}
  }'

# 3) Report the execution outcome for the audit trail
curl -s -X POST "${base}/v1/executions" \\
  -H "Authorization: Bearer $COMPLY_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"request_id": "<request_id>", "status": "success", "duration_ms": 148}'
`;

  const tsSnippet = `declare function chargeGateway(amountUsd: number): Promise<unknown>;

const baseUrl = "${base}";

async function getToken(apiKey: string): Promise<string> {
  const res = await fetch(\`\${baseUrl}/v1/auth/token\`, {
    method: "POST",
    headers: { "X-Comply-Key": apiKey, "Content-Type": "application/json" },
    body: JSON.stringify({ ttl_seconds: 300 }),
  });
  if (!res.ok) throw new Error(\`Comply auth failed: \${res.status}\`);
  return (await res.json()).access_token;
}

export async function guardedCharge(token: string, amountUsd: number) {
  const res = await fetch(\`\${baseUrl}/v1/authorize\`, {
    method: "POST",
    headers: { Authorization: \`Bearer \${token}\`, "Content-Type": "application/json" },
    body: JSON.stringify({
      action: "payments:charge",
      resource: "payments/vendor/northwind-cloud",
      context: { amount_usd: amountUsd, currency: "USD" },
    }),
  });
  const decision = await res.json();
  if (!decision.allowed) {
    throw new Error(
      decision.decision === "require_approval"
        ? \`Human approval needed: \${decision.approval_url}\`
        : decision.reason,
    );
  }
  return chargeGateway(amountUsd);
}
`;

  const snippets = {
    python: { code: pythonSnippet, title: "guarded_payment.py", language: "python", render: () => codeBlock({ code: pythonSnippet, title: "guarded_payment.py", language: "python" }) },
    curl: { code: curlSnippet, title: "terminal", language: "bash", render: () => codeBlock({ code: curlSnippet, title: "terminal", language: "bash" }) },
    typescript: { code: tsSnippet, title: "guard.ts", language: "typescript", render: () => codeBlock({ code: tsSnippet, title: "guard.ts", language: "typescript" }) },
  };
  let activeTab = "python";

  const endpointRows = ENDPOINTS.map(([method, path, auth, purpose]) => {
    const methodClass = method === "GET" ? "method-get" : method === "DELETE" ? "method-delete" : "method-post";
    return `
      <tr>
        <td><span class="method-pill ${methodClass}">${method}</span></td>
        <td><span class="endpoint-path">${esc(path)}</span></td>
        <td><span class="auth-chip">${esc(auth)}</span></td>
        <td><span class="reason-cell" style="-webkit-line-clamp:2;">${esc(purpose)}</span></td>
      </tr>
    `;
  }).join("");

  container.innerHTML = `
    <div class="page">
      <div class="page-head">
        <div class="page-head-copy">
          <div class="page-eyebrow">Build</div>
          <h1 class="page-title">Developers</h1>
          <p class="page-sub">Wrap any tool with a Comply check in a few lines. Use the zero-dependency Python SDK or call the language-agnostic HTTP API directly.</p>
        </div>
        <div class="page-actions">
          <button class="btn btn-secondary" type="button" data-copy="${esc(base)}" data-copy-message="Base URL copied">${icon("copy", 14)}<span>Copy base URL</span></button>
        </div>
      </div>

      <section class="card dev-hero">
        <div class="dev-steps">
          <div class="dev-step">
            <span class="dev-step-num">1</span>
            <div class="dev-step-copy">
              <strong>Register the agent in the console</strong>
              <p>Each agent gets its own identity, short-lived token lifetime, rate limit, and one-time API key.</p>
            </div>
          </div>
          <div class="dev-step">
            <span class="dev-step-num">2</span>
            <div class="dev-step-copy">
              <strong>Store the key in the agent's environment</strong>
              <p><code class="inline-code">export COMPLY_API_KEY="cmp_sk_…"</code> — keys are exchanged for tokens and never sent inside tool calls.</p>
            </div>
          </div>
          <div class="dev-step">
            <span class="dev-step-num">3</span>
            <div class="dev-step-copy">
              <strong>Wrap tools with <code class="inline-code">@comply.tool(...)</code></strong>
              <p>Comply asks for a decision before the function runs, pauses for approval when required, and audits the outcome.</p>
            </div>
          </div>
        </div>
        <div class="flow-card" aria-hidden="true">
          <div class="flow-title">Request lifecycle</div>
          <div class="flow-step"><span class="flow-step-icon">${icon("key", 13)}</span><strong>Agent API key</strong><span>cmp_sk_…</span></div>
          <div class="flow-arrow">${icon("chevronDown", 13)}</div>
          <div class="flow-step"><span class="flow-step-icon">${icon("shieldCheck", 13)}</span><strong>Short-lived token</strong><span>Ed25519 · 15 min</span></div>
          <div class="flow-arrow">${icon("chevronDown", 13)}</div>
          <div class="flow-step"><span class="flow-step-icon">${icon("zap", 13)}</span><strong>Authorize action</strong><span>policy + context</span></div>
          <div class="flow-arrow">${icon("chevronDown", 13)}</div>
          <div class="flow-step"><span class="flow-step-icon">${icon("clipboardCheck", 13)}</span><strong>Execute &amp; audit</strong><span>hash-chained</span></div>
        </div>
      </section>

      <section class="card code-tabs-card">
        <div class="code-tabs-head">
          <div class="code-tabs" role="tablist" aria-label="Quickstart language">
            <button class="code-tab active" type="button" role="tab" id="code-tab-python" aria-selected="true" aria-controls="code-tabs-body" tabindex="0" data-code-tab="python">Python SDK</button>
            <button class="code-tab" type="button" role="tab" id="code-tab-curl" aria-selected="false" aria-controls="code-tabs-body" tabindex="-1" data-code-tab="curl">cURL</button>
            <button class="code-tab" type="button" role="tab" id="code-tab-typescript" aria-selected="false" aria-controls="code-tabs-body" tabindex="-1" data-code-tab="typescript">TypeScript</button>
          </div>
          <span class="code-tabs-note">Base URL <code class="inline-code">${esc(base)}</code></span>
        </div>
        <div class="code-tabs-body" id="code-tabs-body" role="tabpanel" aria-labelledby="code-tab-python">${snippets.python.render()}</div>
      </section>

      <section class="card card-flush">
        <div class="card-head" style="padding: 18px 20px 0; margin-bottom: 12px;">
          <div>
            <h2 class="card-title">HTTP API reference</h2>
            <p class="card-sub">Everything the SDK does is available over plain JSON. Agent routes authenticate with <code class="inline-code">X-Comply-Key</code> or a Bearer token.</p>
          </div>
          ${badge("v1", "neutral")}
        </div>
        <div class="table-wrap">
          <table class="data">
            <thead>
              <tr><th>Method</th><th>Endpoint</th><th>Auth</th><th>Purpose</th></tr>
            </thead>
            <tbody>${endpointRows}</tbody>
          </table>
        </div>
      </section>

      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">How a decision is made</h2>
            <p class="card-sub">The engine is deterministic and explainable. Every response includes a step-by-step trace.</p>
          </div>
          <span class="badge badge-allow">${icon("scale", 12)} Deny by default</span>
        </div>
        <div class="precedence-grid">
          <div class="precedence-item p-deny">
            <div class="precedence-item-num">01</div>
            <strong>Deny</strong>
            <p>A matching deny policy always blocks. Approvals can never override a hard stop.</p>
          </div>
          <div class="precedence-item p-approve">
            <div class="precedence-item-num">02</div>
            <strong>Require approval</strong>
            <p>The action pauses for a human. Approvals are single-use and bound to the request context.</p>
          </div>
          <div class="precedence-item p-allow">
            <div class="precedence-item-num">03</div>
            <strong>Allow</strong>
            <p>Requires entitlement from a role, direct grant, or matching allow policy — and the token must carry the action scope.</p>
          </div>
          <div class="precedence-item">
            <div class="precedence-item-num">04</div>
            <strong>Default deny</strong>
            <p>No entitlement means no access. If a guardrail's context is missing, the guardrail fails safe.</p>
          </div>
        </div>
      </section>

      <section class="install-strip">
        <span class="stat-icon stat-icon-green">${icon("terminal", 16)}</span>
        <div>
          <strong>Install the Python SDK from this repository</strong>
          <div class="hint" style="margin-top:2px;">Zero runtime dependencies · Python 3.11+ · the control plane uses Flask, PyJWT, and cryptography.</div>
        </div>
        <span class="install-command" style="margin-left:auto;">
          <span>pip install -e .</span>
          <button type="button" data-copy="pip install -e ." data-copy-message="Install command copied" aria-label="Copy install command">${icon("copy", 13)}</button>
        </span>
        <button class="btn btn-secondary btn-sm" type="button" data-copy="${esc(jwksUrl)}" data-copy-message="JWKS URL copied">${icon("link", 13)}<span>Copy JWKS URL</span></button>
      </section>
    </div>
  `;

  const tabs = Array.from(container.querySelectorAll("[data-code-tab]"));
  const panel = container.querySelector("#code-tabs-body");
  const activateTab = (button, focus = false) => {
    const tab = button.dataset.codeTab;
    if (!snippets[tab]) return;
    activeTab = tab;
    tabs.forEach((btn) => {
      const selected = btn === button;
      btn.classList.toggle("active", selected);
      btn.setAttribute("aria-selected", selected ? "true" : "false");
      btn.tabIndex = selected ? 0 : -1;
    });
    panel.setAttribute("aria-labelledby", button.id);
    panel.innerHTML = snippets[activeTab].render();
    if (focus) button.focus();
  };
  tabs.forEach((button, index) => {
    button.addEventListener("click", () => activateTab(button));
    button.addEventListener("keydown", (event) => {
      let next = null;
      if (event.key === "ArrowRight") next = tabs[(index + 1) % tabs.length];
      else if (event.key === "ArrowLeft") next = tabs[(index - 1 + tabs.length) % tabs.length];
      else if (event.key === "Home") next = tabs[0];
      else if (event.key === "End") next = tabs[tabs.length - 1];
      if (!next) return;
      event.preventDefault();
      activateTab(next, true);
    });
  });
}
