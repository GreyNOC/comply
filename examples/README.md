# Examples

All examples run against a local Comply server. Start one first:

```bash
python3 -m comply serve
```

## Research agent

```bash
python3 examples/research_agent.py --demo
```

Demonstrates `@comply.tool` allow/deny behavior, an allow policy granting a scoped capability (`reports:publish` for the Research team), and least-privilege denial of an action the agent was never granted (`contacts:export`).

## Billing agent

```bash
python3 examples/billing_agent.py --demo          # small payment runs; large payment returns an approval URL
python3 examples/billing_agent.py --demo --wait   # blocks until a reviewer approves in the console
```

Demonstrates explicit context, amount thresholds, and the SDK's approval-wait flow with `on_approval_required`.

## Async billing agent

```bash
python3 examples/async_agent.py --demo          # async guarded tools and async helpers
python3 examples/async_agent.py --demo --wait   # awaits approval with an async callback
```

Demonstrates `async def` tools, `await comply.authorize_async(...)`, `await comply.me_async()`, and an async `on_approval_required` callback without blocking the event loop.

## Using your own agent

Create an agent in the console, then either pass `--url` and set `COMPLY_API_KEY`, or construct the client directly:

```python
from comply import Comply

comply = Comply(base_url="https://comply.yourcompany.com", api_key=os.environ["COMPLY_API_KEY"])
```

See [`../docs/integrating-agents.md`](../docs/integrating-agents.md) for framework adapters, raw HTTP, and delegation.
