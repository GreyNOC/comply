#!/usr/bin/env python3
"""A billing agent that runs below the approval threshold and pauses above it.

Run against the local demo workspace:

    python3 examples/billing_agent.py --demo

Wait for a reviewer to approve the large payment in the console:

    python3 examples/billing_agent.py --demo --wait

Against your own workspace:

    export COMPLY_URL="http://localhost:8420"
    export COMPLY_API_KEY="cmp_sk_..."
    python3 examples/billing_agent.py
"""

from __future__ import annotations

import argparse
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


def build_client(args: argparse.Namespace) -> Comply:
    if args.demo:
        from comply.server.seed import DEMO_AGENT_KEYS

        api_key = DEMO_AGENT_KEYS["agt_finance_ops"]
    else:
        api_key = os.environ.get("COMPLY_API_KEY")
        if not api_key:
            raise SystemExit("Set COMPLY_API_KEY or pass --demo to use the local demo workspace.")
    return Comply(base_url=args.url, api_key=api_key, purpose="billing-agent-example")


def main() -> int:
    parser = argparse.ArgumentParser(description="Comply billing agent example")
    parser.add_argument("--url", default=os.environ.get("COMPLY_URL", "http://localhost:8420"))
    parser.add_argument("--demo", action="store_true", help="Use the local demo Finance Ops key")
    parser.add_argument("--wait", action="store_true", help="Wait for a human to approve the large payment")
    parser.add_argument("--timeout", type=float, default=300.0, help="Approval wait timeout in seconds")
    args = parser.parse_args()

    try:
        comply = build_client(args)
        identity = comply.me()["agent"]
    except ComplyError as exc:
        print(f"Could not connect to Comply: {exc}")
        print("Start the control plane with: python3 -m comply serve")
        return 1

    print(f"Agent: {identity['name']} ({identity['id']}) · risk tier {identity['risk_tier']}\n")

    def notify(error: ApprovalRequired) -> None:
        print(f"   approval needed · {error.approval_id}")
        print(f"   review at: {error.approval_url}")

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
    def charge_vendor(vendor_id: str, amount_usd: float, currency: str, invoice_id: str) -> dict:
        # Replace with your real payment gateway call.
        return {"status": "charged", "vendor": vendor_id, "amount_usd": amount_usd, "currency": currency, "invoice_id": invoice_id}

    print("1) Pay a small invoice ($85) — below the $500 guardrail")
    try:
        result = charge_vendor("cloudsmith", 85.0, "USD", "INV-1001")
        print(f"   charged · {result}\n")
    except PolicyDenied as exc:
        print(f"   denied · {exc.reason}\n")
        return 1

    print("2) Pay a large invoice ($1,250) — requires human approval")
    try:
        result = charge_vendor("northwind-cloud", 1250.0, "USD", "INV-2041")
        print(f"   charged after review · {result}")
    except ApprovalRequired as exc:
        print(f"   paused · open {exc.approval_url}")
        print("   Re-run with --wait after approving in the console, or call authorize() with the approval_id.")
    except ApprovalDenied as exc:
        print(f"   denied by reviewer · {exc}")
    except ApprovalTimeout as exc:
        print(f"   timed out waiting for review · {exc}")
    except PolicyDenied as exc:
        print(f"   denied by policy · {exc.reason}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
