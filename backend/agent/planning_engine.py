"""Planning Engine.

Converts a ReasoningResult into an executable plan: orders responses by
priority, flags which require human approval, and builds a safe execution plan
that never performs unauthorized network modification.
"""

from __future__ import annotations

from typing import Any


class PlanningEngine:
    def __init__(self) -> None:
        self.action_order = [
            "generate_security_alert",
            "mark_for_investigation",
            "recommend_password_reset",
            "recommend_account_restriction",
            "simulate_ip_block",
            "generate_incident_report",
        ]

    def build_plan(self, reasoning_result: Any) -> dict[str, Any]:
        options = reasoning_result.response_options
        selected = reasoning_result.selected_response

        ordered = sorted(
            options,
            key=lambda o: self.action_order.index(o["action"])
            if o["action"] in self.action_order else 99,
        )

        plan = {
            "incident_event_id": reasoning_result.event_id,
            "threat_category": reasoning_result.threat_category,
            "threat_type": reasoning_result.threat_type,
            "risk_level": reasoning_result.selected_response.get("risk_level"),
            "risk_score": reasoning_result.selected_response.get("risk_score"),
            "primary_action": selected,
            "all_actions": ordered,
            "requires_human_approval": selected.get("requires_approval", False),
            "consequential_actions": [
                o for o in ordered if o.get("consequential")
            ],
            "safe_actions": [o for o in ordered if not o.get("consequential")],
            "justification": reasoning_result.justification,
            "confidence": reasoning_result.confidence,
            "verification": reasoning_result.trace[-1].content if reasoning_result.trace else {},
        }
        return plan

    def is_safe(self, action: dict[str, Any]) -> bool:
        """All actions in IntelliShield are non-destructive by design.

        No actual network blocking, scanning, or account modification is ever
        performed; consequential actions are simulated and require approval.
        """
        return True
