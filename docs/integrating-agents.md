# Integrating agents

Comply is designed to sit between an agent's decision to act and the tool that actually does something. You can integrate via the dependency-free Python SDK or call the HTTP API from any language.

## 1. Register the agent and get an API key

In the console (**Agents → Register agent**) or via `POST /api/agents`, create an identity and copy the one-time API key (`cmp_sk_…`).

```bash
export COMPLY_URL="http://localhost:8420"
export COMPLY_API_KEY="cmp_sk_…"
```

The API key is used only for `POST /v1/auth/token`. Tools never see it.

## 2. Python SDK quickstart

The SDK is exported from the `comply` package and uses only the Python standard library at runtime.

```python
import os
from comply import Comply, ApprovalRequired, ApprovalTimeout, PolicyDenied

comply = Comply(
    base_url=os.environ.get("COMPLY_URL", "http://localhost:8420"),
    api_key=os.environ["COMPLY_API_KEY"],
    purpose="research-agent",
)
```

`base_url` must be an `http://` or `https://` URL without query or fragment, and the SDK refuses HTTP redirects rather than forwarding credentials to another location. No `base_url`/`api_key` are needed if `COMPLY_URL` and `COMPLY_API_KEY` are set:

```python
comply = Comply.from_env()
```

### Guarding a tool

```python
@comply.tool(
    "payments:charge",
    resource="payments/vendor/{vendor_id}",
    wait_for_approval=True,
    approval_timeout=300,
    poll_interval=1.0,
    on_approval_required=lambda err: notify_reviewers(err.approval_url),
)
def charge_vendor(vendor_id: str, amount_usd: float, currency: str = "USD"):
    return gateway.charge(vendor_id, amount_usd, currency)
```

What the decorator does:

1. Builds the `resource` string from the template (using bound function arguments), or calls it if you pass a callable.
2. Builds `context`: an explicit dict/callable if provided; otherwise auto-captures scalar arguments and small scalar lists (e.g. `amount_usd`, `currency`, `vendor_id`, `data_classification`) unless `capture_args=False`.
3. Calls `POST /v1/authorize`.
4. On `require_approval`: invokes `on_approval_required` (if given). If `wait_for_approval=False`, raises `ApprovalRequired`. If `True`, polls `/v1/approvals/{id}` until approved/denied/expired/timeout, then retries authorization with the single-use approval.
5. Runs your function only on `allow`, timing it and reporting `success` or `error` + duration to `POST /v1/executions`.
6. On any denial, raises without calling your function. If the control plane is unreachable, raises `ControlPlaneUnavailable` — fail closed.

### Resource resolution

```python
# Template string — placeholders are filled from function arguments
@comply.tool("docs:write", resource="docs/{space}/{doc_id}")
def update_doc(space: str, doc_id: str, body: str): ...

# Callable — receives the same *args/**kwargs as the tool
@comply.tool("data:query", resource=lambda dataset, **_: f"warehouse/{dataset}")
def query(dataset: str, sql: str): ...

# Omitted — defaults to "tool/<function name>"
@comply.tool("web:search")
def search_web(query: str): ...
```

### Explicit context

Use an explicit dict or callable when you want control over what reviewers and policies see:

```python
@comply.tool(
    "refunds:issue",
    resource="refunds/order/{order_id}",
    context=lambda order_id, amount_usd, **_: {
        "order_id": order_id,
        "amount_usd": amount_usd,
        "currency": "USD",
        "reason": "duplicate charge",
    },
)
def issue_refund(order_id: str, amount_usd: float): ...
```

Notes:

- Server-verified canonical fields (`env`, `team`, `risk_tier`, `weekday`, `hour_utc`, `after_hours`) always override anything a caller supplies with the same name.
- Context is stored in audit events and shown to human reviewers. Avoid unnecessary personal data; send the facts policies and reviewers need.
- Explicit `context={}` disables auto-capture for that tool.

### Using `authorize()` directly

For custom orchestration, skip the decorator and use the decision object:

```python
decision = comply.authorize(
    "payments:charge",
    resource="payments/vendor/northwind-cloud",
    context={"amount_usd": 1250, "currency": "USD"},
)
if decision.allowed:
    ...  # proceed
elif decision.decision == "require_approval":
    print("Review at:", decision.approval_url)
    comply.wait_for_approval(decision.approval_id, timeout=300, poll_interval=1.0)
    retry = comply.authorize(
        "payments:charge",
        resource="payments/vendor/northwind-cloud",
        context={"amount_usd": 1250, "currency": "USD"},
        approval_id=decision.approval_id,
    )
    assert retry.allowed, retry.reason
else:
    print("Denied:", decision.code, decision.reason)
```

`Decision` fields: `decision` (`allow` / `deny` / `require_approval`), `allowed`, `action`, `resource`, `code`, `reason`, `request_id`, `trace`, `approval_id`, `approval_url`, `expires_at`, `approval_status`, and `raw`.

### Approval handling patterns

| Pattern | Behavior |
| --- | --- |
| Fire-and-pause | Default (`wait_for_approval=False`). Raises `ApprovalRequired` with `approval_id` and `approval_url`. Post the link to Slack/email, then resume later using `comply.authorize(..., approval_id=...)` or retry the tool. |
| Wait inline | `wait_for_approval=True`. Callback fires with the approval link, then the SDK polls until a reviewer decides. Best for interactive or low-volume tools. |
| Custom wait loop | Use `comply.authorize()` + `comply.wait_for_approval()` or `comply.get_approval()` directly for custom backoff/notification logic. |

Errors:

- `ApprovalTimeout` — the approval expired or the wait deadline elapsed; the action did not run.
- `ApprovalDenied` — a reviewer denied; carries the approval and note.
- `ApprovalRequired` — approval is needed and waiting was not enabled.

Approvals are bound to the agent, action, resource, **client context**, and delegation chain, and are consumed on first successful use. Retrying with a modified context, a different resource, or the same approval twice is denied.

### Delegation

An agent whose token includes `iam:delegate` can mint a narrower token for itself or another active agent:

```python
worker = research_agent.delegate(
    ["web:search", "docs:read"],
    agent_id="agt_web_worker",
    ttl_seconds=300,
    purpose="Fetch competitor pricing pages",
)

@worker.tool("web:search", resource="web/page/{slug}")
def fetch_page(slug: str):
    return fetch(f"https://example.com/{slug}")

@worker.tool("crm:read", resource="crm/accounts")
def read_crm(account: str):
    return crm.get(account)
```

- `worker` is another `Comply` client using the delegated bearer token.
- Requested scopes must be held by the parent token **and** by the target agent's potential scopes.
- TTL is clamped to the parent token's remaining lifetime and the target/global maximum.
- `worker` has no API key, so it cannot refresh after expiry — mint a fresh delegated token when needed.
- Further delegation requires `iam:delegate` to be included in the delegated scopes.
- Every authorization decision records the actor chain in its trace (`trace.delegation`) and context.

### More SDK options

| Option | Default | Meaning |
| --- | --- | --- |
| `scopes` | all potential scopes | Subset of scopes to request at token exchange. |
| `ttl_seconds` | server default (15 min) | Requested token lifetime; capped by agent/workspace limits. |
| `purpose` | `"agent-sdk"` | Free-text purpose recorded on token issuance. |
| `timeout` | `10.0` | HTTP timeout in seconds. |
| `capture_args` | `True` | Auto-capture scalar tool arguments as context. |
| `strict_audit` | `False` | When True, failure to report execution outcome raises instead of being ignored. |

`comply.me()` returns the authenticated identity, current token claims, and entitlements (useful for startup diagnostics).

### Async agents

The same `Comply` client supports `asyncio` without additional dependencies:

```python
import asyncio
from comply import Comply

comply = Comply.from_env()

async def notify(error):
    await post_to_slack(error.approval_url)

@comply.tool(
    "payments:charge",
    resource="payments/vendor/{vendor_id}",
    wait_for_approval=True,
    on_approval_required=notify,
)
async def charge_vendor(vendor_id: str, amount_usd: float):
    return await gateway.charge(vendor_id, amount_usd)

async def main():
    identity = (await comply.me_async())["agent"]
    decision = await comply.authorize_async("payments:read", "payments/ledger")
    if decision.allowed:
        await charge_vendor("northwind-cloud", 1250)
```

- Decorating an `async def` function returns an async guard. Authorization, approval polling, the tool body, and execution reporting all run without blocking the event loop; synchronous `on_approval_required` callbacks and async callbacks are both supported.
- Async helpers: `authorize_async`, `get_approval_async`, `wait_for_approval_async`, `delegate_async`, and `me_async`. Synchronous methods (`authorize`, `wait_for_approval`, `delegate`, `me`) remain available.
- HTTP calls run in worker threads via `asyncio.to_thread`; approval polling uses `asyncio.sleep`.
- If the control plane is unreachable, async tools raise `ControlPlaneUnavailable` and never execute the body (fail closed).
- During workspace lockdown, token exchange/delegation raises `ComplyRequestError` with `code == "workspace_locked_down"` and status `423`; authorization returns a deny decision with the same code (guarded tools raise `PolicyDenied`).

See [`examples/async_agent.py`](../examples/async_agent.py) for a complete runnable example.

## 3. Raw HTTP flow

Any language or runtime can integrate with six JSON endpoints.

### Exchange API key for a token

```bash
curl -s -X POST "$COMPLY_URL/v1/auth/token" \
  -H "X-Comply-Key: $COMPLY_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"ttl_seconds": 300, "scopes": ["payments:charge", "payments:read"], "purpose": "vendor payment"}'
```

```json
{
  "access_token": "<EdDSA JWT>",
  "token_type": "Bearer",
  "expires_in": 300,
  "expires_at": "2026-12-17T16:35:00Z",
  "scope": "payments:charge payments:read",
  "scopes": ["payments:charge", "payments:read"],
  "jti": "tok_…",
  "agent": {"id": "agt_finance_ops", "name": "Finance Ops", "environment": "production", "risk_tier": "high"}
}
```

### Authorize before acting

```bash
curl -s -X POST "$COMPLY_URL/v1/authorize" \
  -H "Authorization: Bearer $COMPLY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "action": "payments:charge",
    "resource": "payments/vendor/northwind-cloud",
    "context": {"amount_usd": 1250, "currency": "USD", "vendor": "Northwind Cloud"}
  }'
```

```json
{
  "decision": "require_approval",
  "allowed": false,
  "code": "approval_required",
  "reason": "Human approval required by: 'High-value payments need approval'.",
  "action": "payments:charge",
  "resource": "payments/vendor/northwind-cloud",
  "request_id": "req_…",
  "approval_id": "apr_…",
  "approval_url": "http://localhost:8420/#/approvals?focus=apr_…",
  "approval_status": "pending",
  "expires_at": "2026-12-17T16:44:00Z",
  "trace": {
    "steps": [
      {"step": "token_scope", "status": "pass", "detail": "Token includes scope 'payments:charge'."},
      {"step": "agent_status", "status": "pass", "detail": "Agent is active."},
      {"step": "entitlement", "status": "pass", "detail": "Granted by role/direct grant (Finance Agent).", "matched_grants": []},
      {"step": "guardrails", "status": "approval_required", "detail": "Human approval required by: 'High-value payments need approval'.", "evaluations": []},
      {"step": "approval", "status": "required", "detail": "Waiting for human approval (apr_…)."},
      {"step": "decision", "status": "require_approval", "detail": "Human approval required by: 'High-value payments need approval'."}
    ],
    "matched_policies": [{"id": "pol_payment_approval", "name": "High-value payments need approval", "effect": "require_approval", "fail_safe": false}],
    "effective_grants": ["invoices:read", "ledger:read", "ledger:write", "payments:charge", "payments:read", "refunds:issue", "reports:read"]
  }
}
```

A denied response uses `"decision": "deny"`, `"allowed": false`, and a `code` such as `policy_denied`, `token_scope`, `no_entitlement`, `agent_inactive`, `rate_limited`, or `approval_invalid`.

### Poll approval

```bash
curl -s "$COMPLY_URL/v1/approvals/$APPROVAL_ID" -H "Authorization: Bearer $COMPLY_TOKEN"
```

Returns the approval with `status` (`pending`, `approved`, `denied`, `expired`), `decision_note`, `decided_by`, and timestamps.

### Retry with approval

```bash
curl -s -X POST "$COMPLY_URL/v1/authorize" \
  -H "Authorization: Bearer $COMPLY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "action": "payments:charge",
    "resource": "payments/vendor/northwind-cloud",
    "context": {"amount_usd": 1250, "currency": "USD", "vendor": "Northwind Cloud"},
    "approval_id": "apr_…"
  }'
```

### Report execution

```bash
curl -s -X POST "$COMPLY_URL/v1/executions" \
  -H "Authorization: Bearer $COMPLY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"request_id": "req_…", "status": "success", "duration_ms": 148}'
```

Use `"status": "error"` and an `error` string for failed tool calls. Reports are idempotent per request ID.

### Delegate

```bash
curl -s -X POST "$COMPLY_URL/v1/auth/delegate" \
  -H "Authorization: Bearer $PARENT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"agent_id": "agt_web_worker", "scopes": ["web:search"], "ttl_seconds": 300, "purpose": "fetch pages"}'
```

## 4. Downstream token verification (JWKS)

Downstream services can verify an agent token's signature offline via `/.well-known/jwks.json`:

```python
import base64
import jwt  # PyJWT
import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

COMPLY_URL = "http://localhost:8420"
jwks = requests.get(f"{COMPLY_URL}/.well-known/jwks.json", timeout=3).json()
key = jwks["keys"][0]

x = key["x"] + "=" * (-len(key["x"]) % 4)
public_key = Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(x))

claims = jwt.decode(
    agent_token,
    public_key,
    algorithms=["EdDSA"],            # pin the algorithm
    audience="comply-api",
    issuer=f"{COMPLY_URL}",          # matches COMPLY_PUBLIC_URL
)
```

Important: a valid token proves **identity and requested scope**, not that a specific action is currently permitted. Roles, guardrails, suspensions, and approvals are enforced live by `/v1/authorize`. Use JWKS verification for authentication at the edge; call `/v1/authorize` before executing sensitive operations. To revoke all tokens immediately, rotate the signing key (invalidates all tokens; agents re-exchange automatically) or suspend/revoke the agent (its `ver` claim no longer matches).

## 5. Framework adapters

### LangChain / LlamaIndex-style tools

Wrap your tool function with `@comply.tool` first, then expose the wrapped function to the framework:

```python
from langchain_core.tools import StructuredTool

@comply.tool("crm:read", resource="crm/customers/{customer_id}")
def get_customer(customer_id: str) -> str:
    return crm.fetch(customer_id)

langchain_tool = StructuredTool.from_function(
    func=get_customer,          # guarded callable
    name="get_customer",
    description="Look up a customer by ID.",
)
```

### OpenAI-style tool dispatch

```python
TOOLS = {"get_customer": get_customer, "charge_vendor": charge_vendor}

def dispatch(name: str, arguments: dict):
    fn = TOOLS.get(name)
    if fn is None:
        return {"error": f"Unknown tool {name}"}
    try:
        return {"result": fn(**arguments)}
    except PolicyDenied as exc:
        return {"error": "denied", "reason": exc.reason, "request_id": exc.request_id}
    except ApprovalRequired as exc:
        return {"status": "pending_approval", "approval_url": exc.approval_url, "approval_id": exc.approval_id}
```

Handling denials and approvals as structured tool results lets the model explain the block or wait instead of hallucinating success.

### MCP tools / gateways

If your agents call tools over MCP or a shared tool gateway, wrap each tool handler server-side:

```python
@mcp.tool()
@comply.tool("deploy:staging", resource="staging/{service}")
def deploy_staging(service: str, version: str) -> str:
    return deployer.deploy(service, version, environment="staging")
```

For gateways written in another language, implement the raw HTTP flow from section 3: proxy tool calls through a small service that exchanges the agent's credential for a token, calls `/v1/authorize` with the tool name as `action` and a stable resource path, optionally returns the `approval_url` to the caller, and reports `/v1/executions` after the downstream call. Tools that cannot be modified should be placed behind such a gateway rather than exposed directly.
