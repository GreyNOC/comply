#!/usr/bin/env python3
"""A small research agent whose tools are guarded by Comply.

Run against the local demo workspace:

    python3 examples/research_agent.py --demo

Or against your own workspace:

    export COMPLY_URL="http://localhost:8420"
    export COMPLY_API_KEY="cmp_sk_..."
    python3 examples/research_agent.py
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from comply import ApprovalRequired, Comply, ComplyError, PolicyDenied  # noqa: E402


def build_client(args: argparse.Namespace) -> Comply:
    if args.demo:
        from comply.server.seed import DEMO_AGENT_KEYS

        api_key = DEMO_AGENT_KEYS["agt_research_scout"]
    else:
        api_key = os.environ.get("COMPLY_API_KEY")
        if not api_key:
            raise SystemExit("Set COMPLY_API_KEY or pass --demo to use the local demo workspace.")
    return Comply(base_url=args.url, api_key=api_key, purpose="research-agent-example")


def main() -> int:
    parser = argparse.ArgumentParser(description="Comply research agent example")
    parser.add_argument("--url", default=os.environ.get("COMPLY_URL", "http://localhost:8420"))
    parser.add_argument("--demo", action="store_true", help="Use the local demo Research Scout key")
    args = parser.parse_args()

    try:
        comply = build_client(args)
        identity = comply.me()["agent"]
    except ComplyError as exc:
        print(f"Could not connect to Comply: {exc}")
        print("Start the control plane with: python3 -m comply serve")
        return 1

    print(f"Agent: {identity['name']} ({identity['id']}) · team {identity['team_name']} · {identity['environment']}\n")

    # --- Tools ---------------------------------------------------------------

    @comply.tool("web:search", resource="web/search")
    def search_web(query: str) -> list[dict[str, str]]:
        # Replace with your real search client.
        return [
            {"title": "Agent governance market map", "url": "https://example.com/market-map"},
            {"title": "IAM for autonomous agents", "url": "https://example.com/agent-iam"},
        ]

    @comply.tool("docs:read", resource="docs/product/{doc}")
    def read_doc(doc: str) -> str:
        return f"# {doc}\nInternal positioning notes (simulated)."

    @comply.tool("reports:publish", resource="reports/{slug}")
    def publish_report(slug: str, title: str) -> str:
        # Entitlement comes from the Research team's allow policy, not a role.
        return f"Published '{title}' to reports/{slug}"

    @comply.tool("contacts:export", resource="contacts/all")
    def export_contacts() -> str:
        # Research Scout does not hold this scope; the request is denied before this body runs.
        return "This should never be reached."

    # --- Simulated agent run ------------------------------------------------

    print("1) Search the web")
    try:
        results = search_web("agent IAM best practices")
        print(f"   allowed · {len(results)} results returned")
    except PolicyDenied as exc:
        print(f"   denied · {exc.reason}")

    print("\n2) Read an internal doc")
    try:
        doc = read_doc("positioning")
        print(f"   allowed · {doc.splitlines()[0]}")
    except PolicyDenied as exc:
        print(f"   denied · {exc.reason}")

    print("\n3) Publish a report (allow policy grants this capability)")
    try:
        message = publish_report("q4-competitor-brief", "Q4 competitor brief")
        print(f"   allowed · {message}")
    except PolicyDenied as exc:
        print(f"   denied · {exc.reason}")

    print("\n4) Try to bulk-export contacts (least privilege stops this)")
    try:
        export_contacts()
        print("   unexpectedly allowed")
        return 1
    except PolicyDenied as exc:
        print(f"   denied · {exc.reason} (request {exc.request_id})")
    except ApprovalRequired as exc:
        print(f"   needs approval · {exc.approval_url}")

    print("\nDone. Inspect the decisions in the console under Audit log.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
