"""Generate architecture diagrams and flowcharts for IntelliShield.

Saved to screenshots/ for use in the report and README.
"""

import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
import matplotlib.patches as mpatches

OUT = os.path.join(os.path.dirname(os.path.dirname(__file__)), "screenshots")
os.makedirs(OUT, exist_ok=True)

BG = "#0b0e14"
CARD = "#121723"
ACCENT = "#00f2ff"
TEXT = "#e8eef7"
MUTED = "#8b97a8"
DANGER = "#ff4d4d"
OK = "#2ecc71"
WARN = "#f1c40f"


def new_fig(figsize=(12, 7)):
    fig, ax = plt.subplots(figsize=figsize)
    ax.set_facecolor(BG)
    fig.patch.set_facecolor(BG)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 100)
    ax.axis("off")
    return fig, ax


def box(ax, x, y, w, h, text, face=CARD, edge=ACCENT, fs=11, tc=TEXT, bold=True):
    b = FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.6,rounding_size=2",
        linewidth=1.5, edgecolor=edge, facecolor=face, mutation_aspect=1,
    )
    ax.add_patch(b)
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center",
            fontsize=fs, color=tc, weight="bold" if bold else "normal",
            wrap=True)
    return b


def arrow(ax, x1, y1, x2, y2, color=ACCENT, style="-|>", lw=2, ls="-"):
    a = FancyArrowPatch(
        (x1, y1), (x2, y2), arrowstyle=style, mutation_scale=14,
        linewidth=lw, color=color, linestyle=ls, shrinkA=4, shrinkB=4,
    )
    ax.add_patch(a)


def title(ax, text, y=96, fs=16):
    ax.text(50, y, text, ha="center", va="top", fontsize=fs, color=ACCENT,
            weight="bold")


# --------------------------------------------------------------------------- #
# 1. System architecture diagram
# --------------------------------------------------------------------------- #
def arch_diagram():
    fig, ax = new_fig(figsize=(13, 8))
    title(ax, "IntelliShield System Architecture")

    # Layers
    layer_y = {"data": 78, "perception": 62, "detection": 46, "agent": 30, "response": 14}
    layer_label = {
        "data": "DATA / INGESTION", "perception": "PERCEPTION ENGINE",
        "detection": "THREAT DETECTION ENGINE", "agent": "AUTONOMOUS AGENT",
        "response": "RESPONSE & MEMORY",
    }
    for k, yy in layer_y.items():
        ax.text(4, yy + 4, layer_label[k], fontsize=9, color=MUTED,
                style="italic", weight="bold")

    # Data sources
    box(ax, 6, 70, 22, 12, "CSV Upload\n(sample_events.csv)", face=CARD, edge=MUTED, fs=9)
    box(ax, 30, 70, 22, 12, "Sample Auth / Network\nLogs", face=CARD, edge=MUTED, fs=9)
    box(ax, 54, 70, 22, 12, "Simulated Real-time\nSecurity Events", face=CARD, edge=MUTED, fs=9)
    box(ax, 78, 70, 16, 12, "Manual Event\nEntry", face=CARD, edge=MUTED, fs=9)

    # Perception
    box(ax, 30, 54, 40, 12, "Normalization · Feature Extraction\n(bytes_total, is_off_hours, is_weekend)", face=CARD, edge=ACCENT, fs=9)

    # Detection components
    box(ax, 4, 36, 22, 14, "Isolation Forest\nAnomaly Detection", face=CARD, edge=WARN, fs=9)
    box(ax, 28, 36, 22, 14, "RandomForest\nThreat Classifier", face=CARD, edge=WARN, fs=9)
    box(ax, 52, 36, 24, 14, "Rule-Based + Behavioural\nDetection", face=CARD, edge=WARN, fs=9)
    box(ax, 78, 36, 18, 14, "Event\nCorrelation", face=CARD, edge=WARN, fs=9)

    # Agent pipeline
    pipe = ["Observation", "Investigation", "Threat Assessment", "Planning", "Decision", "Action", "Verification"]
    pw = 11.5
    for i, p in enumerate(pipe):
        x = 2 + i * 13.5
        col = DANGER if p == "Decision" else ACCENT
        box(ax, x, 20, pw, 10, p, face=CARD, edge=col, fs=8)
        if i < len(pipe) - 1:
            arrow(ax, x + pw, 25, x + 13.5, 25, color=ACCENT)

    # Response & memory
    box(ax, 4, 4, 30, 10, "Alerts · Investigation Marking\nPassword Reset · Account Restriction\nSimulated IP Block · Incident Reports", face=CARD, edge=OK, fs=8)
    box(ax, 36, 4, 30, 10, "SQLite Memory\nEvents · Incidents · Decisions\nFeedback · Audit Log", face=CARD, edge=OK, fs=8)
    box(ax, 68, 4, 28, 10, "Human Approval Gate\n(all consequential actions)", face=CARD, edge=DANGER, fs=8)

    # Arrows between layers
    arrow(ax, 22, 62, 22, 54, color=ACCENT)
    arrow(ax, 50, 54, 50, 46, color=ACCENT)
    arrow(ax, 15, 36, 15, 30, color=ACCENT)
    arrow(ax, 50, 20, 50, 14, color=ACCENT)
    arrow(ax, 19, 14, 19, 4, color=ACCENT)
    arrow(ax, 51, 14, 51, 4, color=ACCENT)
    arrow(ax, 82, 14, 82, 4, color=DANGER)

    plt.tight_layout()
    plt.savefig(os.path.join(OUT, "architecture.png"), dpi=150, facecolor=BG)
    plt.close()
    print("saved architecture.png")


# --------------------------------------------------------------------------- #
# 2. Reasoning pipeline flowchart
# --------------------------------------------------------------------------- #
def reasoning_flowchart():
    fig, ax = new_fig(figsize=(13, 6))
    title(ax, "Autonomous Reasoning Pipeline")

    steps = [
        ("1. Observation", "What happened?\nEvent, timestamp, source/dest IP,\nports, traffic volume"),
        ("2. Investigation", "Suspicious indicators\n(failed logins, off-hours, large transfers,\nsuspicious IPs, correlated clusters)"),
        ("3. Threat Assessment", "Category · Consequences\nRisk score 0-100 → Informational/Low/Medium/High/Critical"),
        ("4. Planning", "Response options\n(alert, investigate, password reset,\naccount restriction, IP block, report)"),
        ("5. Decision", "Select best response\nbased on risk policy · justification · confidence"),
        ("6. Action", "Propose action (pending approval)\nNo real network / account changes"),
        ("7. Verification", "Safety check\nHuman approval required before execution"),
    ]
    x = 4
    for i, (name, desc) in enumerate(steps):
        col = DANGER if name.startswith("5") else (WARN if name.startswith("6") else ACCENT)
        box(ax, x, 30, 12.6, 34, f"{name}\n{desc}", face=CARD, edge=col, fs=9)
        if i < len(steps) - 1:
            arrow(ax, x + 12.6, 47, x + 14.2, 47, color=ACCENT)
        x += 14.2

    # Approval gate note
    box(ax, 62, 4, 34, 16, "HUMAN APPROVAL GATE\nConsequential actions (password reset,\naccount restriction, IP block) require\nexplicit analyst approval before execution.",
        face="#1a0a0a", edge=DANGER, fs=9, tc="#ffb3b3")
    arrow(ax, 42, 22, 62, 12, color=DANGER, ls="--")

    plt.tight_layout()
    plt.savefig(os.path.join(OUT, "reasoning_pipeline.png"), dpi=150, facecolor=BG)
    plt.close()
    print("saved reasoning_pipeline.png")


# --------------------------------------------------------------------------- #
# 3. Detection methodology
# --------------------------------------------------------------------------- #
def detection_diagram():
    fig, ax = new_fig(figsize=(13, 7))
    title(ax, "Multi-Stage Threat Detection Methodology")

    box(ax, 4, 62, 30, 24, "Normalized Security Events\n(perception engine output)", face=CARD, edge=MUTED, fs=9)

    # Five detectors
    dets = [
        ("Isolation Forest\nAnomaly Score", "Unsupervised multivariate\nanomaly detection", WARN, 4),
        ("RandomForest\nClassifier", "Supervised threat category\nprediction", WARN, 28),
        ("Rule-Based\nDetector", "Known signatures (brute force,\nport scan, large transfer)", WARN, 52),
        ("Behavioural\nAnalyzer", "Login frequency, failed auth,\noff-hours, privilege escalation", WARN, 76),
    ]
    for name, desc, col, xx in dets:
        box(ax, xx, 36, 20, 20, f"{name}\n{desc}", face=CARD, edge=col, fs=8)
        arrow(ax, xx + 10, 36, xx + 10, 62, color=ACCENT)

    box(ax, 40, 8, 20, 20, "Event Correlator\nRelated-event clusters\n(coordinated campaigns)", face=CARD, edge=ACCENT, fs=8)
    arrow(ax, 22, 36, 40, 28, color=ACCENT)
    arrow(ax, 58, 36, 40, 28, color=ACCENT)
    arrow(ax, 92, 36, 40, 28, color=ACCENT)

    box(ax, 68, 62, 28, 24, "Risk Score 0-100\nSeverity · Anomaly · Frequency\nImpact · Confidence · History", face=CARD, edge=OK, fs=9)
    arrow(ax, 50, 8, 68, 62, color=OK)

    plt.tight_layout()
    plt.savefig(os.path.join(OUT, "detection_methodology.png"), dpi=150, facecolor=BG)
    plt.close()
    print("saved detection_methodology.png")


# --------------------------------------------------------------------------- #
# 4. Data flow (ingestion -> dashboard)
# --------------------------------------------------------------------------- #
def data_flow():
    fig, ax = new_fig(figsize=(13, 6))
    title(ax, "End-to-End Data Flow")

    stages = [
        ("Ingest", "CSV upload · manual entry ·\nsimulated stream"),
        ("Detect", "Anomaly + classifier + rules\n+ behaviour + correlation"),
        ("Assess", "Explainable risk score\n(0-100, transparent components)"),
        ("Reason", "7-stage autonomous pipeline\nwith full trace"),
        ("Respond", "Propose safe action →\nhuman approval → simulate + audit"),
        ("Learn", "Feedback (TP/FP/needs investigation)\n→ adaptation notes"),
    ]
    x = 4
    for name, desc in stages:
        box(ax, x, 34, 13, 28, f"{name}\n{desc}", face=CARD, edge=ACCENT, fs=9)
        if name != "Learn":
            arrow(ax, x + 13, 48, x + 14.4, 48, color=ACCENT)
        x += 14.4

    box(ax, 40, 4, 30, 22, "Streamlit Dashboard\n8 sections: live monitoring, threat intelligence,\nagent workspace, investigation, analytics,\nmemory, reports", face=CARD, edge=OK, fs=9)
    arrow(ax, 74, 22, 70, 18, color=OK)

    plt.tight_layout()
    plt.savefig(os.path.join(OUT, "data_flow.png"), dpi=150, facecolor=BG)
    plt.close()
    print("saved data_flow.png")


if __name__ == "__main__":
    arch_diagram()
    reasoning_flowchart()
    detection_diagram()
    data_flow()
    print("All diagrams generated in", OUT)
