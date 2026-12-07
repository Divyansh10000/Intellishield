"""Intelligent Response Engine.

Executes safe defensive responses. All potentially consequential operations
require explicit human approval. No actual network blocking, scanning, or
account modification is performed; actions are simulated and audited.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any


def _now() -> str:
    return datetime.utcnow().isoformat()


class ResponseEngine:
    def __init__(self) -> None:
        self.simulated_blocks: set[str] = set()
        self.restricted_accounts: set[str] = set()

    def propose(self, action: dict[str, Any], event: dict[str, Any],
                actor: str = "analyst") -> dict[str, Any]:
        """Build a response proposal record (not yet executed)."""
        return {
            "action": action.get("action"),
            "label": action.get("label"),
            "type": action.get("type"),
            "target": event.get("source_ip") or event.get("user", "unknown"),
            "event_id": event.get("event_id"),
            "requires_approval": bool(action.get("requires_approval", False)),
            "consequential": bool(action.get("consequential", False)),
            "status": "proposed",
            "proposed_by": actor,
            "proposal_note": action.get("description", ""),
        }

    def execute(self, proposal: dict[str, Any], approved: bool,
                actor: str = "analyst") -> dict[str, Any]:
        """Execute (or simulate) a response only if approved for consequential actions."""
        action = proposal.get("action")
        target = proposal.get("target", "unknown")

        if proposal.get("requires_approval") and not approved:
            return {
                "action": action,
                "target": target,
                "status": "rejected",
                "result": "Not executed: human approval required and not granted.",
                "executed_by": actor,
                "executed_at": None,
            }

        if action == "generate_security_alert":
            result = f"Alert raised for event {proposal.get('event_id')}."
            status = "executed"
        elif action == "mark_for_investigation":
            result = f"Event {proposal.get('event_id')} marked for investigation."
            status = "executed"
        elif action == "recommend_password_reset":
            result = f"Password reset recommended for account {target}."
            status = "simulated"
        elif action == "recommend_account_restriction":
            self.restricted_accounts.add(target)
            result = f"Account {target} temporarily restricted (simulated)."
            status = "simulated"
        elif action == "simulate_ip_block":
            self.simulated_blocks.add(target)
            result = (
                f"IP {target} added to local watchlist; blocking simulated "
                "(no real network change)."
            )
            status = "simulated"
        elif action == "generate_incident_report":
            result = f"Incident report generated for event {proposal.get('event_id')}."
            status = "executed"
        else:
            result = f"No handler for action {action}."
            status = "rejected"

        return {
            "action": action,
            "target": target,
            "status": status,
            "result": result,
            "executed_by": actor,
            "executed_at": _now(),
        }

    def is_blocked(self, ip: str) -> bool:
        return ip in self.simulated_blocks

    def is_restricted(self, account: str) -> bool:
        return account in self.restricted_accounts
