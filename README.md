# IntelliShield

**IntelliShield: An Intelligent Autonomous Cybersecurity Threat Detection & Response Agent**

A complete, working AI agent that behaves like a junior security operations analyst — continuously perceiving security events, detecting suspicious patterns, correlating related activity, assessing risk, reasoning about threats, planning defensive responses, and improving through analyst feedback.

## Problem

Traditional security tools generate large volumes of alerts without adequately explaining their significance or helping teams prioritize responses. Small organizations, educational institutions, and businesses often lack a dedicated SOC analyst to triage and investigate these alerts.

IntelliShield addresses this by acting as an autonomous junior analyst that:
- Monitors incoming security events
- Identifies suspicious activities using multiple detection approaches
- Correlates related events into coordinated campaigns
- Classifies threats and calculates explainable risk scores
- Recommends safe defensive responses (all requiring human approval)
- Learns from analyst feedback (true/false positive)

## Features

- **Perception Engine:** CSV log uploads, manual event entry, simulated real-time event stream
- **Threat Detection:** Isolation Forest anomaly detection, RandomForest threat classifier, configurable rule-based detection, behavioural analysis, event correlation
- **Risk Assessment:** Transparent, explainable 0–100 risk score mapped to Informational/Low/Medium/High/Critical
- **Autonomous Reasoning:** Observation → Investigation → Threat Assessment → Planning → Decision → Action → Verification pipeline with full traceability
- **Response Engine:** Alerts, investigation marking, password reset recommendations, account restriction, simulated IP blocking/watchlist, incident reports — all consequential actions require explicit human approval
- **Agent Memory:** SQLite persistence of events, detections, incidents, investigations, decisions, responses, and feedback
- **Feedback & Adaptation:** True positive / false positive / needs investigation labeling with adaptation notes
- **Streamlit Dashboard:** Dark cybersecurity-themed UI with 8 sections (Dashboard, Live Monitoring, Threat Intelligence, AI Agent Workspace, Incident Investigation, Analytics, Agent Memory, Reports)
- **Reports:** Downloadable CSV and PDF incident reports
- **FastAPI Backend:** REST API with input validation, file-type/size limits, SQL injection protection, audit logging

## Architecture

```
Perception → Detection (Anomaly / Classifier / Rules / Behaviour / Correlation)
    → Risk Assessment → Reasoning → Planning → Response (pending approval) → Memory
```

IntelliShield never performs actual network blocking, unauthorized scanning, or destructive account modifications. All actions are simulated and audited.

## Technology Stack

- Python 3.11+
- FastAPI (backend)
- Streamlit (frontend)
- SQLite (database)
- Scikit-learn (ML)
- Pandas / NumPy (data)
- Plotly (visualizations)
- fpdf2 / python-docx (reports)

## Installation

```bash
# Clone the repository
git clone <repository-url>
cd IntelliShield

# Create a virtual environment
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Copy environment config
cp .env.example .env
```

### Run the backend

```bash
cd IntelliShield
python backend/main.py
# API available at http://127.0.0.1:8001
```

### Run the frontend

```bash
cd IntelliShield
streamlit run frontend/app.py
```

## Quick Demonstration

1. Launch the backend and frontend.
2. Upload `data/sample_events.csv` (1000 synthetic events: normal auth, brute force, port scans, data exfiltration, privilege escalation, C2 beacons) — or start Live Monitoring simulation.
3. Click **Run Analysis Pipeline** on the Dashboard.
4. The agent detects threats, correlates related events, assigns risk scores, and creates incidents.
5. Open **AI Agent Workspace** or **Incident Investigation** to view the full reasoning trace (observation, evidence, threat assessment, response plan, justification).
6. Approve or reject a proposed defensive action — it is logged in the audit trail.
7. Mark a detection as true/false positive in **Agent Memory** to see adaptation notes.
8. Download a CSV/PDF incident report from **Reports**.

## Model Evaluation

The classifier is evaluated with train/test split, reporting precision, recall, F1-score, confusion matrix, and ROC-AUC. Results are stored in `models/` and the database `model_metadata` table.

## Safety

- No actual network activity, scanning, or account modification is performed.
- All potentially consequential responses require explicit human approval.
- File uploads are validated for type (CSV only) and size (max 10 MB).
- All database writes use parameterized queries.
- No hardcoded credentials; configuration via environment variables.

## License

MIT License — see `LICENSE`.
