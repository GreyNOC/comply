#!/usr/bin/env python3
"""Async billing agent whose guarded tools run on an asyncio event loop.

Run against the local demo workspace:

    python3 examples/async_agent.py --demo

Wait for a reviewer to approve the large payment in the console:

    python3 examples/async_agent.py --demo --wait

Against your own workspace:

    export COMPLY_URL="http://localhost:8420"
    export COMPLY_API_KEY="cmp_sk_..."
    python3 examples/async_agent.py
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from comply import (  # noqa: E402
    ApprovalDenied,
    ApprovalRequired,
    ApprovalTimeout,
    Comply,
    ComplyError,
    PolicyDenied,
)


async def notify(error: ApprovalRequired) -> None:
    """Async hooks work too: the SDK awaits the callback when it returns an awaitable."""
    await asyncio.sleep(0)
    print(f"   approval needed · {error.approval_id}")
    print(f"   review at: {error.approval_url}")


def build_client(args: argparse.Namespace) -> Comply:
    if args.demo:
        from comply.server.seed import DEMO_AGENT_KEYS

        api_key = DEMO_AGENT_KEYS["agt_finance_ops"]
    else:
        api_key = os.environ.get("COMPLY_API_KEY")
        if not api_key:
            raise SystemExit("Set COMPLY_API_KEY or pass --demo to use the local demo workspace.")
    return Comply(base_url=args.url, api_key=api_key, purpose="async-agent-example")


async def run(args: argparse.Namespace, comply: Comply) -> int:
    @comply.tool(
        "payments:charge",
        resource="payments/vendor/{vendor_id}",
        context=lambda vendor_id, amount_usd, currency, invoice_id, **_: {
            "vendor": vendor_id.replace("-", " ").title(),
            "amount_usd": amount_usd,
            "currency": currency,
            "invoice_id": invoice_id,
        },
        wait_for_approval=args.wait,
        approval_timeout=args.timeout,
        on_approval_required=notify,
    )
    async def charge_vendor(vendor_id: str, amount_usd: float, currency: str, invoice_id: str) -> dict:
        # Simulate an async payment gateway call. Replace with your real client.
        await asyncio.sleep(0.05)
        return {
            "status": "charged",
            "vendor": vendor_id,
            "amount_usd": amount_usd,
            "currency": currency,
            "invoice_id": invoice_id,
        }

    @comply.tool("payments:read", resource="payments/ledger")
    async def read_ledger() -> str:
        await asyncio.sleep(0.01)
        return "ledger snapshot (simulated)"

    identity = (await comply.me_async())["agent"]
    print(f"Agent: {identity['name']} ({identity['id']}) · risk tier {identity['risk_tier']}\n")

    print("1) Read the ledger with async helpers")
    try:
        decision = await comply.authorize_async("payments:read", "payments/ledger")
        print(f"   authorize_async · {decision.decision} · {decision.reason}")
        print(f"   {await read_ledger()}\n")
    except PolicyDenied as exc:
        print(f"   denied · {exc.reason}\n")
        return 1

    print("2) Pay a small invoice ($85) — below the $500 guardrail")
    try:
        result = await charge_vendor("cloudsmith", 85.0, "USD", "INV-3001")
        print(f"   charged · {result}\n")
    except PolicyDenied as exc:
        print(f"   denied · {exc.reason}\n")
        return 1

    print("3) Pay a large invoice ($1,250) — requires human approval")
    try:
        result = await charge_vendor("northwind-cloud", 1250.0, "USD", "INV-3041")
        print(f"   charged after review · {result}")
    except ApprovalRequired as exc:
        print(f"   paused · open {exc.approval_url}")
        print("   Re-run with --wait after approving, or call await comply.authorize_async(..., approval_id=...).")
    except ApprovalDenied as exc:
        print(f"   denied by reviewer · {exc}")
    except ApprovalTimeout as exc:
        print(f"   timed out waiting for review · {exc}")
    except PolicyDenied as exc:
        print(f"   denied by policy · {exc.reason}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Comply async billing agent example")
    parser.add_argument("--url", default=os.environ.get("COMPLY_URL", "http://localhost:8420"))
    parser.add_argument("--demo", action="store_true", help="Use the local demo Finance Ops key")
    parser.add_argument("--wait", action="store_true", help="Wait for a human to approve the large payment")
    parser.add_argument("--timeout", type=float, default=300.0, help="Approval wait timeout in seconds")
    args = parser.parse_args()

    try:
        comply = build_client(args)
    except ComplyError as exc:
        print(f"Could not connect to Comply: {exc}")
        return 1
    try:
        return asyncio.run(run(args, comply))
    except ComplyError as exc:
        print(f"Comply error: {exc}")
        print("Start the control plane with: python3 -m comply serve")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
