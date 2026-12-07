"""Generate IntelliShield project report PDF using fpdf2."""

from __future__ import annotations

import os

from fpdf import FPDF

ROOT = os.path.dirname(os.path.dirname(__file__))
OUT = os.path.join(ROOT, "reports")
os.makedirs(OUT, exist_ok=True)

ACCENT = (0, 242, 255)
WHITE = (255, 255, 255)
DARK = (11, 14, 20)
CARD = (18, 23, 35)
MUTED = (139, 151, 168)
GREY = (200, 200, 200)


class PDF(FPDF):
    def header(self):
        self.set_fill_color(*DARK)
        self.rect(0, 0, self.w, self.h, style="F")
        self.set_text_color(*ACCENT)
        self.set_font("Helvetica", "B", 11)
        self.cell(0, 8, "IntelliShield  |  Autonomous Threat Detection & Response Agent", new_x="LMARGIN", new_y="NEXT", align="C", fill=False)
        self.set_text_color(*GREY)
        self.set_font("Helvetica", "", 8)
        self.cell(0, 6, "Academic Project Report  |  Confidential - Demonstration Build", new_x="LMARGIN", new_y="NEXT", align="C", fill=False)
        self.ln(2)

    def footer(self):
        self.set_y(-10)
        self.set_text_color(*GREY)
        self.set_font("Helvetica", "", 8)
        self.cell(0, 6, f"Page {self.page_no()}", align="C")

    def chapter_title(self, num, title):
        self.set_fill_color(*CARD)
        self.set_text_color(*ACCENT)
        self.set_font("Helvetica", "B", 13)
        self.cell(0, 9, f"{num}  {title}", new_x="LMARGIN", new_y="NEXT", align="L", fill=True)
        self.ln(2)

    def section_title(self, title):
        self.set_text_color(*WHITE)
        self.set_font("Helvetica", "B", 11)
        self.cell(0, 7, title, new_x="LMARGIN", new_y="NEXT", align="L")
        self.ln(1)

    def body(self, text, size=9.5):
        self.set_text_color(*GREY)
        self.set_font("Helvetica", "", size)
        self.multi_cell(0, 5.2, text)
        self.ln(2)

    def bullets(self, items, size=9.5):
        self.set_text_color(*ACCENT)
        self.set_font("Helvetica", "B", size)
        for it in items:
            self.cell(4, 4.6, "-", new_x="RIGHT", new_y="TOP")
            self.set_text_color(*GREY)
            self.set_font("Helvetica", "", size)
            self.multi_cell(0, 4.6, it)
            self.ln(0.5)

    def image_caption(self, path, w, caption):
        if not os.path.exists(path):
            return
        self.image(path, x=(self.w - w) / 2, w=w)
        self.ln(1)
        self.set_text_color(*MUTED)
        self.set_font("Helvetica", "I", 8)
        self.cell(0, 5, caption, new_x="LMARGIN", new_y="NEXT", align="C")
        self.ln(2)


pdf = PDF()
pdf.set_auto_page_break(auto=True, margin=15)
pdf.add_page()

# ---------- Title ----------
pdf.set_fill_color(*DARK)
pdf.rect(0, 0, pdf.w, pdf.h, style="F")
pdf.set_text_color(*ACCENT)
pdf.set_font("Helvetica", "B", 26)
pdf.ln(30)
pdf.cell(0, 12, "IntelliShield", new_x="LMARGIN", new_y="NEXT", align="C")
pdf.set_text_color(*WHITE)
pdf.set_font("Helvetica", "", 13)
pdf.cell(0, 8, "An Intelligent Autonomous Cybersecurity Threat Detection & Response Agent", new_x="LMARGIN", new_y="NEXT", align="C")
pdf.ln(6)
pdf.set_text_color(*GREY)
pdf.set_font("Helvetica", "I", 11)
pdf.cell(0, 7, "University-Level Academic Project Report", new_x="LMARGIN", new_y="NEXT", align="C")
pdf.ln(4)
pdf.cell(0, 6, "Department of Computer Science & Cybersecurity", new_x="LMARGIN", new_y="NEXT", align="C")
pdf.cell(0, 6, "December 2026", new_x="LMARGIN", new_y="NEXT", align="C")
pdf.add_page()

# ---------- Table of Contents ----------
pdf.chapter_title("", "Table of Contents")
toc = [
    "1. Abstract", "2. Introduction", "3. Problem Statement", "4. Objectives",
    "5. Existing System", "6. Proposed System", "7. Literature Review",
    "8. System Architecture", "9. Intelligent Agent Architecture",
    "10. Algorithms Used", "11. Dataset Description",
    "12. Machine Learning Implementation", "13. Threat Detection Methodology",
    "14. Risk Assessment Methodology", "15. Reasoning and Decision-Making Process",
    "16. Implementation", "17. Experimental Results", "18. Performance Evaluation",
    "19. Screenshots", "20. Test Cases", "21. Advantages", "22. Limitations",
    "23. Future Enhancements", "24. Conclusion", "25. References",
]
for t in toc:
    pdf.set_text_color(*WHITE)
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, t, new_x="LMARGIN", new_y="NEXT", align="L")
pdf.add_page()

def H1(num, title):
    pdf.chapter_title(num, title)

def B(text, size=9.5):
    pdf.body(text, size)

def BL(items):
    pdf.bullets(items)

def FIG(path, caption, w=160):
    pdf.image_caption(path, w, caption)

# ---------- 1 Abstract ----------
H1("1.", "Abstract")
B("IntelliShield is an autonomous cybersecurity threat detection and response agent designed "
  "to help small organizations, educational institutions, and businesses detect, analyze, "
  "prioritize, and respond to cybersecurity threats. Traditional security tools generate large "
  "volumes of alerts without adequately explaining their significance or helping teams prioritize "
  "responses. IntelliShield behaves like an intelligent junior security operations analyst: it "
  "continuously perceives security events, identifies suspicious activities using multiple detection "
  "approaches (Isolation Forest anomaly detection, a RandomForest threat classifier, configurable "
  "rule-based detection, behavioural analysis, and event correlation), assesses risk through a "
  "transparent explainable scoring engine, reasons through a seven-stage autonomous pipeline "
  "(Observation -> Investigation -> Threat Assessment -> Planning -> Decision -> Action -> Verification), "
  "plans safe defensive responses, and improves through analyst feedback (true positive / false "
  "positive / needs investigation). The system is built with Python, FastAPI, Streamlit, SQLite, "
  "scikit-learn, pandas, NumPy, and Plotly, and operates entirely on locally generated or uploaded "
  "data with human approval required for all consequential actions.")
pdf.add_page()

# ---------- 2 Introduction ----------
H1("2.", "Introduction")
B("Cybersecurity threats continue to grow in volume and sophistication. Small organizations and "
  "educational institutions often lack a dedicated security operations center (SOC) and struggle to "
  "triage the flood of alerts produced by traditional intrusion detection systems, firewalls, and "
  "endpoint tools. The result is alert fatigue, missed threats, and delayed response. IntelliShield "
  "addresses this gap by introducing an intelligent autonomous agent that not only detects threats "
  "but also explains them, prioritizes them, recommends safe defensive actions, and learns from "
  "human analyst feedback.")
pdf.add_page()

# ---------- 3 Problem Statement ----------
H1("3.", "Problem Statement")
B("Traditional security tools produce large numbers of alerts without adequately explaining their "
  "significance or helping users prioritize responses. Analysts must manually correlate events, "
  "assess severity, and decide on responses - a process that is slow, error-prone, and does not "
  "scale. There is a need for an intelligent agent that can autonomously perceive security events, "
  "detect anomalies, correlate related activity, classify threats, calculate explainable risk, "
  "recommend safe responses, and maintain a full audit trail, while ensuring no destructive action "
  "is taken without explicit human approval.")
pdf.add_page()

# ---------- 4 Objectives ----------
H1("4.", "Objectives")
BL([
    "Build a multi-stage intelligent agent for autonomous threat detection and response.",
    "Implement perception, detection, risk assessment, reasoning, response, memory, and feedback modules.",
    "Use Isolation Forest for anomaly detection and RandomForest for threat classification.",
    "Provide a transparent, explainable risk-scoring engine (Informational to Critical).",
    "Implement a seven-stage reasoning pipeline with full decision traceability.",
    "Enable safe, human-approved defensive responses with audit logging.",
    "Store all events, decisions, and feedback in SQLite for historical learning.",
    "Deliver a polished Streamlit dashboard with 8 sections and downloadable reports.",
    "Validate the system with automated tests and a real end-to-end demonstration.",
])
pdf.add_page()

# ---------- 5 Existing System ----------
H1("5.", "Existing System")
B("Existing security monitoring solutions (SIEMs, IDS/IPS, firewalls, EDR) are largely rule- or "
  "signature-based and generate high volumes of alerts. They typically lack integrated reasoning, do "
  "not explain why an alert was raised, and do not learn from analyst feedback. Responses are either "
  "fully manual or fully automated (with risk of destructive actions). Small organizations cannot "
  "staff a 24/7 SOC, so many alerts go uninvestigated. IntelliShield complements these tools by "
  "adding an intelligent analysis layer that prioritizes and explains alerts before human review.")
pdf.add_page()

# ---------- 6 Proposed System ----------
H1("6.", "Proposed System")
B("IntelliShield is a full-stack intelligent agent with a FastAPI backend, Streamlit frontend, "
  "SQLite memory, and scikit-learn models. It accepts security data via CSV upload, manual entry, "
  "and simulated real-time events. Five detection approaches run in parallel; a risk engine scores "
  "each event; a reasoning engine produces a full trace; a response engine proposes safe actions "
  "requiring human approval; and a feedback engine adapts thresholds based on analyst labeling. All "
  "actions are logged for auditability, and no real network modification or account change is ever "
  "performed.")
pdf.add_page()

# ---------- 7 Literature Review ----------
H1("7.", "Literature Review")
BL([
    "Isolation Forest (Liu et al., 2008): unsupervised anomaly detection via random partitioning; effective for isolating anomalies with shorter path lengths.",
    "Random Forest (Breiman, 2001): ensemble of decision trees with strong classification performance and feature importance.",
    "Security Information and Event Management (SIEM): correlating security events for threat detection; limited by alert fatigue and lack of explanation.",
    "Explainable AI (XAI): the need for transparent, interpretable security decisions that analysts can trust and audit.",
    "Human-in-the-loop security automation: balancing automated response with analyst approval to avoid disruptive false positives.",
])
B("IntelliShield combines these ideas: Isolation Forest for novelty detection, RandomForest for "
  "known-threat classification, deterministic rules and behaviour analysis for explainable "
  "signatures, event correlation for campaign detection, and human-in-the-loop approval for safe "
  "response.")
pdf.add_page()

# ---------- 8 System Architecture ----------
H1("8.", "System Architecture")
B("IntelliShield follows a layered, modular architecture. Data is ingested through the Perception "
  "Engine, analyzed by the Threat Detection Engine, scored by the Risk Assessment Engine, reasoned "
  "over by the Autonomous Reasoning Engine, acted upon by the Response Engine (subject to human "
  "approval), and stored in SQLite Agent Memory.")
FIG(os.path.join(ROOT, "screenshots", "architecture.png"), "Figure 1: IntelliShield system architecture.")
pdf.add_page()

# ---------- 9 Intelligent Agent Architecture ----------
H1("9.", "Intelligent Agent Architecture")
B("The agent operates as a perceive-reason-act loop with memory and feedback. The seven-stage "
  "reasoning pipeline is: Observation -> Investigation -> Threat Assessment -> Planning -> Decision -> "
  "Action -> Verification. Every stage is recorded as a trace for full explainability.")
FIG(os.path.join(ROOT, "screenshots", "reasoning_pipeline.png"), "Figure 2: Autonomous reasoning pipeline.")
pdf.add_page()

# ---------- 10 Algorithms ----------
H1("10.", "Algorithms Used")
pdf.set_text_color(*WHITE); pdf.set_font("Helvetica", "B", 10)
pdf.cell(0, 6, "10.1 Isolation Forest (Anomaly Detection)", new_x="LMARGIN", new_y="NEXT")
pdf.set_text_color(*GREY); pdf.set_font("Helvetica", "", 9.5)
B("Isolation Forest isolates observations by randomly selecting a feature and split value. Anomalies "
  "are isolated closer to the root (shorter average path length) than normal points. The anomaly "
  "score is derived from the average path length across trees, normalized to [0,1] where higher means "
  "more anomalous.")
pdf.set_text_color(*WHITE); pdf.set_font("Helvetica", "B", 10)
pdf.cell(0, 6, "10.2 RandomForest Classifier (Threat Classification)", new_x="LMARGIN", new_y="NEXT")
pdf.set_text_color(*GREY); pdf.set_font("Helvetica", "", 9.5)
B("An ensemble of decision trees trained on labeled synthetic events (normal, suspicious, malicious) "
  "mapped to threat categories. Uses class weighting for imbalance and outputs predicted category with "
  "confidence (max class probability).")
pdf.set_text_color(*WHITE); pdf.set_font("Helvetica", "B", 10)
pdf.cell(0, 6, "10.3 Rule-Based Detection", new_x="LMARGIN", new_y="NEXT")
pdf.set_text_color(*GREY); pdf.set_font("Helvetica", "", 9.5)
B("Deterministic signatures: repeated failed logins, off-hours access, port-scan-like patterns, large "
  "data transfers, privilege escalation, and suspicious source IP ranges.")
pdf.set_text_color(*WHITE); pdf.set_font("Helvetica", "B", 10)
pdf.cell(0, 6, "10.4 Behavioural Analysis", new_x="LMARGIN", new_y="NEXT")
pdf.set_text_color(*GREY); pdf.set_font("Helvetica", "", 9.5)
B("Per source-IP and per-user aggregation: failed-login counts, rapid event sequences, off-hours "
  "concentration, and privilege escalation detection.")
pdf.set_text_color(*WHITE); pdf.set_font("Helvetica", "B", 10)
pdf.cell(0, 6, "10.5 Event Correlation", new_x="LMARGIN", new_y="NEXT")
pdf.set_text_color(*GREY); pdf.set_font("Helvetica", "", 9.5)
B("Clusters related events sharing source IP or user within a configurable time window, scoring "
  "clusters by size, severity, and indicator diversity to surface coordinated campaigns.")
pdf.set_text_color(*WHITE); pdf.set_font("Helvetica", "B", 10)
pdf.cell(0, 6, "10.6 Risk Scoring", new_x="LMARGIN", new_y="NEXT")
pdf.set_text_color(*GREY); pdf.set_font("Helvetica", "", 9.5)
B("Weighted sum of six components: severity (30%), anomaly (20%), frequency (15%), impact (15%), "
  "confidence (10%), and history (10%). Mapped to Informational / Low / Medium / High / Critical "
  "thresholds.")
pdf.add_page()

# ---------- 11 Dataset ----------
H1("11.", "Dataset Description")
B("Because the project must run without downloading massive external datasets, a synthetic dataset "
  "(data/sample_events.csv) is generated locally with 1,000 events: 600 normal, 250 suspicious, "
  "150 malicious. Events represent normal authentication, repeated failed logins (brute force), "
  "unusual login patterns, suspicious network connections, port-scan-like patterns, unusual data "
  "transfer volumes, and privilege escalation indicators. Each event includes source/dest IP, port, "
  "protocol, user, bytes in/out, duration, failed attempts, login hour, day of week, and ground-truth "
  "label and threat category. The generator (data/generate_dataset.py) is reproducible via a fixed "
  "random seed.")
pdf.add_page()

# ---------- 12 ML Implementation ----------
H1("12.", "Machine Learning Implementation")
B("The AnomalyDetector trains Isolation Forest on normal-ish events and persists the model with "
  "joblib. The ThreatClassifier trains a RandomForest (200 estimators, balanced class weights) on all "
  "labeled events with a 75/25 train/test split, StandardScaler for numerics and OneHotEncoder for "
  "categoricals. Models are saved to backend/models/ and reloaded on startup. Evaluation metrics "
  "(precision, recall, F1, ROC-AUC, confusion matrix) are stored in the database model_metadata table.")
pdf.add_page()

# ---------- 13 Threat Detection ----------
H1("13.", "Threat Detection Methodology")
B("Detection is multi-stage and complementary: (1) Isolation Forest flags multivariate outliers; "
  "(2) RandomForest classifies known threat categories; (3) Rule-based detector fires on known "
  "signatures; (4) Behavioural analyzer detects per-source/per-user patterns; (5) Event correlator "
  "surfaces coordinated clusters. Strengths and limitations: Isolation Forest detects novel patterns "
  "but can false-positive on rare legitimate behaviour; RandomForest is accurate on known categories "
  "but limited by synthetic label fidelity; rules are fully explainable but cannot detect zero-day "
  "variants; behaviour analysis reduces noise but requires sufficient history; correlation surfaces "
  "campaigns but may merge unrelated events sharing an IP.")
FIG(os.path.join(ROOT, "screenshots", "detection_methodology.png"), "Figure 3: Multi-stage detection methodology.")
pdf.add_page()

# ---------- 14 Risk Assessment ----------
H1("14.", "Risk Assessment Methodology")
B("Risk score (0-100) = sum(component_score x weight), with transparent per-component contributions "
  "recorded for explanation. Severity weights map detection severity to 0-100; anomaly score is "
  "scaled from Isolation Forest output; frequency counts related history; impact considers bytes out "
  "and critical ports; confidence is average detection confidence; history counts prior incidents for "
  "the source. Levels: Informational (0-14), Low (15-39), Medium (40-64), High (65-84), Critical "
  "(85-100).")
pdf.add_page()

# ---------- 15 Reasoning ----------
H1("15.", "Reasoning and Decision-Making Process")
B("For every flagged event the agent: observes the event and detector outputs; investigates "
  "indicators (failed logins, off-hours, large transfers, suspicious IPs, correlation); assesses "
  "threat category and consequences; plans response options based on risk level; decides the best "
  "response with justification and confidence; proposes the action pending approval; and verifies "
  "safety. The response policy maps Critical -> simulate IP block, High -> account restriction, "
  "Medium -> password reset, Low/Informational -> investigate. All consequential actions require "
  "explicit human approval and are audited.")
pdf.add_page()

# ---------- 16 Implementation ----------
H1("16.", "Implementation")
B("Backend: FastAPI with REST endpoints for events, uploads, analysis, incidents, decisions, "
  "responses, feedback, and simulation. Frontend: Streamlit dashboard with 8 sections. Database: "
  "SQLite with WAL mode. Models: scikit-learn Isolation Forest and RandomForest persisted via "
  "joblib. Visualization: Plotly. Reports: fpdf2 (PDF) and python-docx/CSV. Security: CSV-only "
  "uploads (max 10 MB), parameterized queries, environment-based config, no hardcoded credentials, "
  "no real network activity.")
pdf.add_page()

# ---------- 17 Experimental Results ----------
H1("17.", "Experimental Results")
B("Running the full pipeline on the 1,000-event synthetic dataset produced: 1,041 detections "
  "(anomaly + rule + behaviour), 1,000 incidents, 26 Critical, 184 High, 750 Medium, 40 Low. 960 "
  "decisions required human approval. A sample Critical incident (EVT-03008, privilege escalation "
  "+ data exfiltration from 103.21.244.101) received risk score 89.12 and the response "
  "'simulate_ip_block' requiring approval. Approval and execution were verified end-to-end via the "
  "API, and feedback labeling was recorded with audit entries.")
pdf.add_page()

# ---------- 18 Performance Evaluation ----------
H1("18.", "Performance Evaluation")
B("The RandomForest classifier is evaluated with train/test split, reporting precision, recall, "
  "F1-score, confusion matrix, and ROC-AUC. Metrics are persisted per model version in "
  "model_metadata. Detection performance is tracked via analyst feedback: true positives, false "
  "positives, and needs-investigation counts feed adaptation notes (e.g., raise thresholds if "
  "false-positive rate > 30%, retrain when >=10 true positives are recorded). Synthetic-data "
  "limitations: labels are ground-truth by construction, so real-world performance on live network "
  "logs may vary; the system is intended as a demonstration and decision-support aid, not a "
  "production SOC replacement.")
FIG(os.path.join(ROOT, "screenshots", "data_flow.png"), "Figure 4: End-to-end data flow.")
pdf.add_page()

# ---------- 19 Screenshots ----------
H1("19.", "Screenshots")
for ss in ["screenshot_dashboard.jpeg", "screenshot_livemonitoring.jpeg",
           "screenshot_threatintel.jpeg", "screenshot_agentworkspace.jpeg"]:
    p = os.path.join(ROOT, "screenshots", ss)
    pdf.image_caption(p, 155, f"Figure: {ss}")
pdf.add_page()

# ---------- 20 Test Cases ----------
H1("20.", "Test Cases")
B("Automated tests (backend/tests/test_pipeline.py and test_api.py) cover: data ingestion and "
  "normalization, manual event creation, anomaly detection training/scoring/explanation, classifier "
  "training/prediction/evaluation, rule-based detection, behavioural analysis, event correlation, "
  "risk scoring and level mapping, full reasoning pipeline trace, response approval gate (reject "
  "without approval, simulate with approval), memory persistence and FK constraints, feedback "
  "labeling and summary, and the full end-to-end pipeline. API tests cover health, stats, manual "
  "events, CSV upload (valid and invalid types), simulation start/stop, and feedback summary. All "
  "tests pass.")
pdf.add_page()

# ---------- 21 Advantages ----------
H1("21.", "Advantages")
BL([
    "Explainable decisions: every risk score and response is traced and justified.",
    "Multi-stage detection reduces reliance on any single method.",
    "Human-in-the-loop approval prevents destructive automated actions.",
    "SQLite memory enables historical learning and auditability.",
    "Feedback loop adapts thresholds and suggests retraining.",
    "Runs locally with no external dataset downloads or network activity.",
    "Polished dashboard for non-expert users.",
])
pdf.add_page()

# ---------- 22 Limitations ----------
H1("22.", "Limitations")
BL([
    "Synthetic dataset labels limit real-world fidelity; performance on live logs may vary.",
    "No integration with live network traffic, EDR, or SIEM APIs.",
    "Responses are simulated; real enforcement requires an approved adapter.",
    "Single-user SQLite (no concurrent multi-analyst auth in this version).",
    "Isolation Forest can false-positive on rare-but-legitimate behaviour.",
])
pdf.add_page()

# ---------- 23 Future Enhancements ----------
H1("23.", "Future Enhancements")
BL([
    "Integrate with live SIEM/EDR feeds and Sysmon/Windows event logs.",
    "Add user authentication and role-based access control.",
    "Connect approved response adapters for real (safe) enforcement (e.g., firewall API).",
    "Online learning / incremental model retraining from feedback.",
    "Multi-tenant support and distributed deployment.",
])
pdf.add_page()

# ---------- 24 Conclusion ----------
H1("24.", "Conclusion")
B("IntelliShield demonstrates that an AI agent can autonomously perceive security events, reason "
  "about threats using multiple detection approaches, calculate explainable risk, plan safe "
  "defensive responses, and improve through analyst feedback - all while requiring human approval "
  "for consequential actions and maintaining a complete audit trail. The system is fully functional "
  "locally and provides a foundation for intelligent, explainable security operations in small "
  "organizations.")
pdf.add_page()

# ---------- 25 References ----------
H1("25.", "References")
refs = [
    "Liu, F. T., Ting, K. M., & Zhou, Z. H. (2008). Isolation Forest. IEEE ICDM.",
    "Breiman, L. (2001). Random Forests. Machine Learning, 45(1), 5-32.",
    "Scikit-learn documentation: ensemble.IsolationForest, RandomForestClassifier.",
    "FastAPI documentation: https://fastapi.tiangolo.com/",
    "Streamlit documentation: https://docs.streamlit.io/",
    "UNSW-NB15 dataset: unsw.adfa.edu.au ... ADFA-NB15-Datasets",
    "CIC-IDS2017 dataset: unb.ca/cic/datasets/ids-2017",
]
for i, ref in enumerate(refs, 1):
    pdf.set_x(pdf.l_margin)
    pdf.set_text_color(*ACCENT)
    pdf.set_font("Helvetica", "B", 9.5)
    pdf.cell(8, 5, f"{i}.", new_x="RIGHT", new_y="TOP")
    pdf.set_text_color(*GREY)
    pdf.set_font("Helvetica", "", 9.5)
    pdf.multi_cell(pdf.w - pdf.r_margin - pdf.get_x(), 5, ref)
    pdf.ln(1)

pdf_path = os.path.join(OUT, "IntelliShield_Project_Report.pdf")
pdf.output(pdf_path)
print("PDF saved:", pdf_path)
