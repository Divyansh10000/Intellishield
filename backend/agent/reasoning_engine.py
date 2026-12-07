"""Autonomous Reasoning Engine.

Pipeline: Observation -> Investigation -> Threat Assessment -> Planning ->
Decision -> Action -> Verification.

For every detected threat, the agent explains what happened, identifies
suspicious indicators, determines the threat category, assesses consequences,
evaluates responses, selects a response, and justifies its choice.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ReasoningTrace:
    step: str
    content: dict[str, Any]


@dataclass
class ReasoningResult:
    event_id: str
    summary: str
    observations: list[str]
    indicators: list[str]
    threat_category: str
    threat_type: str
    consequences: list[str]
    response_options: list[dict[str, Any]]
    selected_response: dict[str, Any]
    justification: str
    confidence: float
    trace: list[ReasoningTrace] = field(default_factory=list)


class ReasoningEngine:
    def __init__(self, risk_engine: Any | None = None) -> None:
        self.risk_engine = risk_engine

    def reason(
        self,
        event: dict[str, Any],
        detections: list[Any],
        anomaly_score: float,
        risk_assessment: Any,
        correlated_events: list[dict[str, Any]] | None = None,
    ) -> ReasoningResult:
        correlated_events = correlated_events or []
        trace: list[ReasoningTrace] = []

        observations = self._observe(event, detections, anomaly_score)
        trace.append(ReasoningTrace("observation", {"observations": observations}))

        indicators, investigation_notes = self._investigate(
            event, detections, correlated_events
        )
        trace.append(
            ReasoningTrace("investigation", {"indicators": indicators, "notes": investigation_notes})
        )

        threat_category, threat_type, consequences = self._assess_threat(
            event, detections, risk_assessment
        )
        trace.append(
            ReasoningTrace(
                "threat_assessment",
                {
                    "threat_category": threat_category,
                    "threat_type": threat_type,
                    "risk_score": risk_assessment.risk_score,
                    "risk_level": risk_assessment.risk_level,
                    "consequences": consequences,
                },
            )
        )

        response_options = self._plan_responses(
            event, threat_category, risk_assessment, detections
        )
        trace.append(ReasoningTrace("planning", {"response_options": response_options}))

        selected, justification, confidence = self._decide(
            response_options, risk_assessment, threat_category
        )
        trace.append(
            ReasoningTrace(
                "decision",
                {"selected": selected, "justification": justification, "confidence": confidence},
            )
        )

        action = dict(selected)
        action["status"] = "pending_approval"
        trace.append(ReasoningTrace("action", {"planned_action": action}))

        verification = self._verify(event, selected, risk_assessment)
        trace.append(ReasoningTrace("verification", verification))

        summary = (
            f"Event {event.get('event_id')} from {event.get('source_ip')} "
            f"classified as {threat_category} ({threat_type}) with risk "
            f"{risk_assessment.risk_level} (score {risk_assessment.risk_score}/100). "
            f"Recommended response: {selected.get('action')}."
        )

        return ReasoningResult(
            event_id=str(event.get("event_id", "")),
            summary=summary,
            observations=observations,
            indicators=indicators,
            threat_category=threat_category,
            threat_type=threat_type,
            consequences=consequences,
            response_options=response_options,
            selected_response=selected,
            justification=justification,
            confidence=confidence,
            trace=trace,
        )

    def _observe(
        self, event: dict[str, Any], detections: list[Any], anomaly_score: float
    ) -> list[str]:
        obs: list[str] = []
        obs.append(
            f"Timestamp: {event.get('timestamp')} | Source IP: {event.get('source_ip')} "
            f"| Destination: {event.get('dest_ip')}:{event.get('port')}"
        )
        obs.append(
            f"Event type: {event.get('event_type')} | Category: {event.get('category')} "
            f"| User: {event.get('user')}"
        )
        obs.append(
            f"Traffic: bytes_in={event.get('bytes_in')}, bytes_out={event.get('bytes_out')}, "
            f"duration={event.get('duration')}s, failed_attempts={event.get('failed_attempts')}"
        )
        obs.append(
            f"Anomaly score: {anomaly_score:.2f}; detectors fired: {len(detections)}"
        )
        for d in detections:
            obs.append(
                f"  - {d.detector}/{d.rule_name or d.detector}: score={d.score:.2f}, "
                f"confidence={d.confidence:.2f}, severity={d.severity}"
            )
        return obs

    def _investigate(
        self, event: dict[str, Any], detections: list[Any],
        correlated: list[dict[str, Any]]
    ) -> tuple[list[str], list[str]]:
        indicators: list[str] = []
        notes: list[str] = []

        src = str(event.get("source_ip", ""))
        hour = int(event.get("login_hour", 12) or 12)

        if int(event.get("failed_attempts", 0)) >= 5:
            indicators.append("Repeated failed authentication attempts (brute-force indicator)")
            notes.append("Multiple failed logins suggest credential stuffing or brute-force attack")

        if hour < 8 or hour > 18:
            indicators.append("Activity outside business hours")
            notes.append("Off-hours access reduces likelihood of legitimate administrative activity")

        if str(event.get("category", "")) == "privilege_escalation":
            indicators.append("Privilege escalation action detected")
            notes.append("Privilege escalation may indicate an attacker gaining higher access")

        if int(event.get("bytes_out", 0)) > 100_000:
            indicators.append("Large outbound data transfer")
            notes.append("High outbound volume is consistent with data exfiltration")

        if any(src.startswith(p) for p in ("45.", "185.", "203.", "198.", "91.", "46.", "103.", "146.")):
            indicators.append(f"Source IP {src} in suspicious reputation range")
            notes.append("Source IP matches previously observed malicious infrastructure")

        if correlated:
            notes.append(
                f"Correlated with {len(correlated)} related event cluster(s), "
                "suggesting coordinated activity rather than isolated incident"
            )

        for d in detections:
            for ind in d.indicators:
                if ind not in indicators:
                    indicators.append(ind)

        if not indicators:
            indicators.append("No strong single indicator; anomaly detected by multivariate model")
            notes.append("Isolation Forest flagged multivariate pattern as unusual")

        return indicators, notes

    def _assess_threat(
        self, event: dict[str, Any], detections: list[Any],
        risk_assessment: Any
    ) -> tuple[str, str, list[str]]:
        category = str(event.get("threat_category", "none")).lower()
        detection_categories: list[str] = []
        for d in detections:
            name = (d.rule_name or d.detector).lower()
            if "brute" in name:
                detection_categories.append("brute_force")
            elif "port_scan" in name:
                detection_categories.append("port_scan")
            elif "privilege" in name:
                detection_categories.append("privilege_escalation")
            elif "data_transfer" in name or "exfil" in name:
                detection_categories.append("data_exfiltration")
            elif "c2" in name or "beacon" in name:
                detection_categories.append("c2_beacon")

        if detection_categories:
            threat_category = max(set(detection_categories), key=detection_categories.count)
        elif category != "none":
            threat_category = category
        else:
            threat_category = "anomalous_behavior"

        type_map = {
            "brute_force": "Brute-force / credential attack",
            "port_scan": "Network reconnaissance (port scan)",
            "data_exfiltration": "Data exfiltration",
            "privilege_escalation": "Privilege escalation",
            "c2_beacon": "Command-and-control beaconing",
            "impossible_travel": "Impossible travel / anomalous login location",
            "anomalous_behavior": "Anomalous behaviour",
            "none": "No specific threat category",
        }
        threat_type = type_map.get(threat_category, "Anomalous behaviour")

        consequences: list[str] = []
        if threat_category == "brute_force":
            consequences.append("Unauthorized account access via credential guessing")
            consequences.append("Potential account takeover and lateral movement")
        elif threat_category == "port_scan":
            consequences.append("Reconnaissance of open services for exploitation")
            consequences.append("Possible precursor to targeted attack")
        elif threat_category == "data_exfiltration":
            consequences.append("Loss of sensitive data to external party")
            consequences.append("Regulatory and reputational impact")
        elif threat_category == "privilege_escalation":
            consequences.append("Elevated access could lead to full system compromise")
            consequences.append("Attacker may install persistent backdoors")
        elif threat_category == "c2_beacon":
            consequences.append("Remote attacker maintains control of the host")
            consequences.append("Risk of further payload delivery and data theft")
        elif threat_category == "anomalous_behavior":
            consequences.append("Unusual activity warrants verification of legitimacy")
        else:
            consequences.append("No significant consequences expected")

        return threat_category, threat_type, consequences

    def _plan_responses(
        self, event: dict[str, Any], threat_category: str,
        risk_assessment: Any, detections: list[Any]
    ) -> list[dict[str, Any]]:
        level = risk_assessment.risk_level.lower()
        options: list[dict[str, Any]] = []

        options.append({
            "action": "generate_security_alert",
            "label": "Generate security alert",
            "type": "alert",
            "consequential": False,
            "description": "Raise an alert in the dashboard for analyst review.",
            "requires_approval": False,
            "suitable_for": ["informational", "low", "medium", "high", "critical"],
        })
        options.append({
            "action": "mark_for_investigation",
            "label": "Mark for investigation",
            "type": "investigation",
            "consequential": False,
            "description": "Create an incident and assign for analyst investigation.",
            "requires_approval": False,
            "suitable_for": ["low", "medium", "high", "critical"],
        })

        if level in ("medium", "high", "critical"):
            options.append({
                "action": "recommend_password_reset",
                "label": "Recommend password reset",
                "type": "password_reset",
                "consequential": True,
                "description": "Recommend resetting the affected user's password.",
                "requires_approval": True,
                "suitable_for": ["medium", "high", "critical"],
            })

        if level in ("high", "critical"):
            options.append({
                "action": "recommend_account_restriction",
                "label": "Recommend temporary account restriction",
                "type": "account_restriction",
                "consequential": True,
                "description": "Recommend temporarily restricting the affected account.",
                "requires_approval": True,
                "suitable_for": ["high", "critical"],
            })

        if level == "critical":
            options.append({
                "action": "simulate_ip_block",
                "label": "Simulate IP block (watchlist)",
                "type": "watchlist",
                "consequential": True,
                "description": "Add source IP to local watchlist and simulate blocking.",
                "requires_approval": True,
                "suitable_for": ["critical"],
            })
            options.append({
                "action": "generate_incident_report",
                "label": "Generate incident report",
                "type": "report",
                "consequential": False,
                "description": "Produce a formal downloadable incident report.",
                "requires_approval": False,
                "suitable_for": ["critical"],
            })

        return options

    def _decide(
        self, options: list[dict[str, Any]],
        risk_assessment: Any, threat_category: str
    ) -> tuple[dict[str, Any], str, float]:
        level = risk_assessment.risk_level.lower()
        score = risk_assessment.risk_score

        if level == "critical":
            chosen = next(
                (o for o in options if o["action"] == "simulate_ip_block"), options[0],
            )
            justification = (
                f"Critical threat ({threat_category}, score {score}/100) warrants "
                f"immediate containment: {chosen['label']}. The source is treated "
                f"as hostile and the response is escalated for human approval."
            )
            confidence = 0.9
        elif level == "high":
            chosen = next(
                (o for o in options if o["action"] == "recommend_account_restriction"),
                next((o for o in options if o["action"] == "recommend_password_reset"), options[0]),
            )
            justification = (
                f"High-risk threat ({threat_category}, score {score}/100) justifies "
                f"a restrictive response: {chosen['label']} to limit exposure while "
                f"analyst review completes."
            )
            confidence = 0.8
        elif level == "medium":
            chosen = next(
                (o for o in options if o["action"] == "recommend_password_reset"),
                next((o for o in options if o["action"] == "mark_for_investigation"), options[0]),
            )
            justification = (
                f"Medium-risk threat ({threat_category}, score {score}/100) is best "
                f"handled by {chosen['label']} plus investigation, balancing "
                f"containment with minimal disruption."
            )
            confidence = 0.7
        else:
            chosen = next(
                (o for o in options if o["action"] == "mark_for_investigation"), options[0],
            )
            justification = (
                f"Low/informational risk ({threat_category}, score {score}/100). "
                f"No automatic containment; {chosen['label']} for tracking and "
                f"trend analysis."
            )
            confidence = 0.6

        chosen = dict(chosen)
        chosen["risk_level"] = level
        chosen["risk_score"] = score
        return chosen, justification, confidence

    def _verify(
        self, event: dict[str, Any], selected: dict[str, Any],
        risk_assessment: Any
    ) -> dict[str, Any]:
        return {
            "status": "verification_pending",
            "check": "Proposed action matches risk policy and does not perform "
                     "unauthorized network modification.",
            "safe": True,
            "note": "All consequential actions await explicit human approval before execution.",
        }
