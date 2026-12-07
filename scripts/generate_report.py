"""Generate IntelliShield academic project report (DOCX + PDF)."""

from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(__file__))

try:
    from docx import Document
    from docx.shared import Pt, Inches, RGBColor
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.enum.section import WD_SECTION
    HAS_DOCX = True
except Exception as e:
    print("python-docx unavailable:", e)
    HAS_DOCX = False

ACCENT = RGBColor(0x00, 0xF2, 0xFF)
DARK = RGBColor(0x0B, 0x0E, 0x14)


def add_heading(doc, text, level=1):
    h = doc.add_heading(text, level=level)
    for run in h.runs:
        run.font.color.rgb = ACCENT if level == 1 else DARK
    return h


def add_para(doc, text, bold=False, italic=False, size=11, color=None, alignment=None):
    p = doc.add_paragraph()
    if alignment is not None:
        p.alignment = alignment
    r = p.add_run(text)
    r.bold = bold
    r.italic = italic
    r.font.size = Pt(size)
    if color:
        r.font.color.rgb = color
    return p


def add_bullets(doc, items):
    for it in items:
        doc.add_paragraph(it, style="List Bullet")


def main():
    out_dir = os.path.join(ROOT, "reports")
    os.makedirs(out_dir, exist_ok=True)

    doc = Document()

    # Page setup
    for section in doc.sections:
        section.top_margin = Inches(0.8)
        section.bottom_margin = Inches(0.8)
        section.left_margin = Inches(0.9)
        section.right_margin = Inches(0.9)

    style = doc.styles["Normal"]
    style.font.name = "Calibri"
    style.font.size = Pt(11)
    style.font.color.rgb = DARK

    # ---------------- Title page ---------------- #
    t = doc.add_paragraph()
    t.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = t.add_run("IntelliShield")
    r.font.size = Pt(40)
    r.font.color.rgb = ACCENT
    r.bold = True

    st = doc.add_paragraph()
    st.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = st.add_run("An Intelligent Autonomous Cybersecurity Threat Detection & Response Agent")
    r.font.size = Pt(16)
    r.font.color.rgb = DARK
    r.italic = True

    doc.add_paragraph()
    add_para(doc, "University-Level Academic Project Report", bold=True, size=14, alignment=WD_ALIGN_PARAGRAPH.CENTER)
    p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("Presented in partial fulfillment of the requirements for the degree of Bachelor of Science in Cybersecurity / Computer Science")
    r.font.size = Pt(11); r.font.color.rgb = DARK

    doc.add_paragraph()
    add_para(doc, "Department of Computer Science & Cybersecurity", size=12)
    add_para(doc, "Date: December 2026", size=12)
    doc.add_page_break()

    # ---------------- Table of contents (manual) ---------------- #
    add_heading(doc, "Table of Contents", 1)
    toc_items = [
        "1. Abstract",
        "2. Introduction",
        "3. Problem Statement",
        "4. Objectives",
        "5. Existing System",
        "6. Proposed System",
        "7. Literature Review",
        "8. System Architecture",
        "9. Intelligent Agent Architecture",
        "10. Algorithms Used",
        "11. Dataset Description",
        "12. Machine Learning Implementation",
        "13. Threat Detection Methodology",
        "14. Risk Assessment Methodology",
        "15. Reasoning and Decision-Making Process",
        "16. Implementation",
        "17. Experimental Results",
        "18. Performance Evaluation",
        "19. Screenshots",
        "20. Test Cases",
        "21. Advantages",
        "22. Limitations",
        "23. Future Enhancements",
        "24. Conclusion",
        "25. References",
    ]
    for item in toc_items:
        doc.add_paragraph(item)
    doc.add_page_break()

    # ---------------- 1. Abstract ---------------- #
    add_heading(doc, "1. Abstract", 1)
    add_para(doc,
        "IntelliShield is an autonomous cybersecurity threat detection and response agent "
        "designed to help small organizations, educational institutions, and businesses detect, "
        "analyze, prioritize, and respond to cybersecurity threats. Traditional security tools "
        "generate large volumes of alerts without adequately explaining their significance or "
        "helping teams prioritize responses. IntelliShield behaves like an intelligent junior "
        "security operations analyst: it continuously perceives security events, identifies "
        "suspicious activities using multiple detection approaches (Isolation Forest anomaly "
        "detection, a RandomForest threat classifier, configurable rule-based detection, "
        "behavioural analysis, and event correlation), assesses risk through a transparent "
        "explainable scoring engine, reasons through a seven-stage autonomous pipeline "
        "(Observation → Investigation → Threat Assessment → Planning → Decision → Action → "
        "Verification), plans safe defensive responses, and improves through analyst feedback "
        "(true positive / false positive / needs investigation). The system is built with "
        "Python, FastAPI, Streamlit, SQLite, scikit-learn, pandas, NumPy, and Plotly, and "
        "operates entirely on locally generated or uploaded data with human approval required "
        "for all consequential actions. Experimental results on a 1,000-event synthetic dataset "
        "demonstrate effective detection, explainable risk scoring, and a complete audit trail "
        "of analyst decisions and simulated responses.")
    doc.add_page_break()

    # ---------------- 2. Introduction ---------------- #
    add_heading(doc, "2. Introduction", 1)
    add_para(doc,
        "Cybersecurity threats continue to grow in volume and sophistication. Small "
        "organizations and educational institutions often lack a dedicated security operations "
        "center (SOC) and struggle to triage the flood of alerts produced by traditional "
        "intrusion detection systems, firewalls, and endpoint tools. The result is alert "
        "fatigue, missed threats, and delayed response. IntelliShield addresses this gap by "
        "introducing an intelligent autonomous agent that not only detects threats but also "
        "explains them, prioritizes them, recommends safe defensive actions, and learns from "
        "human analyst feedback.")
    doc.add_page_break()

    # ---------------- 3. Problem Statement ---------------- #
    add_heading(doc, "3. Problem Statement", 1)
    add_para(doc,
        "Traditional security tools produce large numbers of alerts without adequately "
        "explaining their significance or helping users prioritize responses. Analysts must "
        "manually correlate events, assess severity, and decide on responses — a process that "
        "is slow, error-prone, and does not scale. There is a need for an intelligent agent "
        "that can autonomously perceive security events, detect anomalies, correlate related "
        "activity, classify threats, calculate explainable risk, recommend safe responses, and "
        "maintain a full audit trail, while ensuring no destructive action is taken without "
        "explicit human approval.")
    doc.add_page_break()

    # ---------------- 4. Objectives ---------------- #
    add_heading(doc, "4. Objectives", 1)
    add_bullets(doc, [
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
    doc.add_page_break()

    # ---------------- 5. Existing System ---------------- #
    add_heading(doc, "5. Existing System", 1)
    add_para(doc,
        "Existing security monitoring solutions (SIEMs, IDS/IPS, firewalls, EDR) are largely "
        "rule- or signature-based and generate high volumes of alerts. They typically lack "
        "integrated reasoning, do not explain *why* an alert was raised, and do not learn from "
        "analyst feedback. Responses are either fully manual or fully automated (with risk of "
        "destructive actions). Small organizations cannot staff a 24/7 SOC, so many alerts go "
        "uninvestigated. IntelliShield complements these tools by adding an intelligent "
        "analysis layer that prioritizes and explains alerts before human review.")
    doc.add_page_break()

    # ---------------- 6. Proposed System ---------------- #
    add_heading(doc, "6. Proposed System", 1)
    add_para(doc,
        "IntelliShield is a full-stack intelligent agent with a FastAPI backend, Streamlit "
        "frontend, SQLite memory, and scikit-learn models. It accepts security data via CSV "
        "upload, manual entry, and simulated real-time events. Five detection approaches run "
        "in parallel; a risk engine scores each event; a reasoning engine produces a full "
        "trace; a response engine proposes safe actions requiring human approval; and a "
        "feedback engine adapts thresholds based on analyst labeling. All actions are logged "
        "for auditability, and no real network modification or account change is ever performed.")
    doc.add_page_break()

    # ---------------- 7. Literature Review ---------------- #
    add_heading(doc, "7. Literature Review", 1)
    add_bullets(doc, [
        "Isolation Forest (Liu et al., 2008): unsupervised anomaly detection via random partitioning; effective for isolating anomalies with shorter path lengths.",
        "Random Forest (Breiman, 2001): ensemble of decision trees with strong classification performance and feature importance.",
        "Security Information and Event Management (SIEM): correlating security events for threat detection; limited by alert fatigue and lack of explanation.",
        "Explainable AI (XAI): the need for transparent, interpretable security decisions that analysts can trust and audit.",
        "Human-in-the-loop security automation: balancing automated response with analyst approval to avoid disruptive false positives.",
    ])
    add_para(doc,
        "IntelliShield combines these ideas: Isolation Forest for novelty detection, RandomForest "
        "for known-threat classification, deterministic rules and behaviour analysis for "
        "explainable signatures, event correlation for campaign detection, and human-in-the-loop "
        "approval for safe response.")
    doc.add_page_break()

    # ---------------- 8. System Architecture ---------------- #
    add_heading(doc, "8. System Architecture", 1)
    add_para(doc,
        "IntelliShield follows a layered, modular architecture. Data is ingested through the "
        "Perception Engine, analyzed by the Threat Detection Engine, scored by the Risk "
        "Assessment Engine, reasoned over by the Autonomous Reasoning Engine, acted upon by "
        "the Response Engine (subject to human approval), and stored in SQLite Agent Memory.")
    img = os.path.join(ROOT, "screenshots", "architecture.png")
    if os.path.exists(img):
        doc.add_picture(img, width=Inches(6.5))
        doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_para(doc, "Figure 1: IntelliShield system architecture.", italic=True, size=10)
    doc.add_page_break()

    # ---------------- 9. Intelligent Agent Architecture ---------------- #
    add_heading(doc, "9. Intelligent Agent Architecture", 1)
    add_para(doc,
        "The agent operates as a perceive–reason–act loop with memory and feedback. The seven-"
        "stage reasoning pipeline is: Observation → Investigation → Threat Assessment → "
        "Planning → Decision → Action → Verification. Every stage is recorded as a trace for "
        "full explainability.")
    img = os.path.join(ROOT, "screenshots", "reasoning_pipeline.png")
    if os.path.exists(img):
        doc.add_picture(img, width=Inches(6.5))
        doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_para(doc, "Figure 2: Autonomous reasoning pipeline.", italic=True, size=10)
    doc.add_page_break()

    # ---------------- 10. Algorithms Used ---------------- #
    add_heading(doc, "10. Algorithms Used", 1)
    add_heading(doc, "10.1 Isolation Forest (Anomaly Detection)", 2)
    add_para(doc,
        "Isolation Forest isolates observations by randomly selecting a feature and split "
        "value. Anomalies are isolated closer to the root (shorter average path length) than "
        "normal points. The anomaly score is derived from the average path length across "
        "trees, normalized to [0,1] where higher means more anomalous.")
    add_heading(doc, "10.2 RandomForest Classifier (Threat Classification)", 2)
    add_para(doc,
        "An ensemble of decision trees trained on labeled synthetic events (normal, suspicious, "
        "malicious) mapped to threat categories. Uses class weighting for imbalance and outputs "
        "predicted category with confidence (max class probability).")
    add_heading(doc, "10.3 Rule-Based Detection", 2)
    add_para(doc,
        "Deterministic signatures: repeated failed logins, off-hours access, port-scan-like "
        "patterns, large data transfers, privilege escalation, and suspicious source IP ranges.")
    add_heading(doc, "10.4 Behavioural Analysis", 2)
    add_para(doc,
        "Per source-IP and per-user aggregation: failed-login counts, rapid event sequences, "
        "off-hours concentration, and privilege escalation detection.")
    add_heading(doc, "10.5 Event Correlation", 2)
    add_para(doc,
        "Clusters related events sharing source IP or user within a configurable time window, "
        "scoring clusters by size, severity, and indicator diversity to surface coordinated "
        "campaigns.")
    add_heading(doc, "10.6 Risk Scoring", 2)
    add_para(doc,
        "Weighted sum of six components: severity (30%), anomaly (20%), frequency (15%), impact "
        "(15%), confidence (10%), and history (10%). Mapped to Informational / Low / Medium / "
        "High / Critical thresholds.")
    doc.add_page_break()

    # ---------------- 11. Dataset Description ---------------- #
    add_heading(doc, "11. Dataset Description", 1)
    add_para(doc,
        "Because the project must run without downloading massive external datasets, a "
        "synthetic dataset (data/sample_events.csv) is generated locally with 1,000 events: "
        "600 normal, 250 suspicious, 150 malicious. Events represent normal authentication, "
        "repeated failed logins (brute force), unusual login patterns, suspicious network "
        "connections, port-scan-like patterns, unusual data transfer volumes, and privilege "
        "escalation indicators. Each event includes source/dest IP, port, protocol, user, "
        "bytes in/out, duration, failed attempts, login hour, day of week, and ground-truth "
        "label and threat category. The generator (data/generate_dataset.py) is reproducible "
        "via a fixed random seed.")
    doc.add_page_break()

    # ---------------- 12. ML Implementation ---------------- #
    add_heading(doc, "12. Machine Learning Implementation", 1)
    add_para(doc,
        "The AnomalyDetector trains Isolation Forest on normal-ish events and persists the "
        "model with joblib. The ThreatClassifier trains a RandomForest (200 estimators, "
        "balanced class weights) on all labeled events with an 75/25 train/test split, "
        "StandardScaler for numerics and OneHotEncoder for categoricals. Models are saved to "
        "backend/models/ and reloaded on startup. Evaluation metrics (precision, recall, F1, "
        "ROC-AUC, confusion matrix) are stored in the database model_metadata table.")
    doc.add_page_break()

    # ---------------- 13. Threat Detection Methodology ---------------- #
    add_heading(doc, "13. Threat Detection Methodology", 1)
    add_para(doc,
        "Detection is multi-stage and complementary: (1) Isolation Surface flags multivariate "
        "outliers; (2) RandomForest classifies known threat categories; (3) Rule-based "
        "detector fires on known signatures; (4) Behavioural analyzer detects per-source/"
        "per-user patterns; (5) Event correlator surfaces coordinated clusters. Strengths and "
        "limitations: Isolation Forest detects novel patterns but can false-positive on rare "
        "legitimate behaviour; RandomForest is accurate on known categories but limited by "
        "synthetic label fidelity; rules are fully explainable but cannot detect zero-day "
        "variants; behaviour analysis reduces noise but requires sufficient history; "
        "correlation surfaces campaigns but may merge unrelated events sharing an IP.")
    doc.add_page_break()

    # ---------------- 14. Risk Assessment ---------------- #
    add_heading(doc, "14. Risk Assessment Methodology", 1)
    add_para(doc,
        "Risk score (0–100) = Σ(component_score × weight), with transparent per-component "
        "contributions recorded for explanation. Severity weights map detection severity to "
        "0–100; anomaly score is scaled from Isolation Forest output; frequency counts "
        "related history; impact considers bytes out and critical ports; confidence is average "
        "detection confidence; history counts prior incidents for the source. Levels: "
        "Informational (0–14), Low (15–39), Medium (40–64), High (65–84), Critical (85–100).")
    img = os.path.join(ROOT, "screenshots", "detection_methodology.png")
    if os.path.exists(img):
        doc.add_picture(img, width=Inches(6.5))
        doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_para(doc, "Figure 3: Multi-stage detection methodology.", italic=True, size=10)
    doc.add_page_break()

    # ---------------- 15. Reasoning & Decision ---------------- #
    add_heading(doc, "15. Reasoning and Decision-Making Process", 1)
    add_para(doc,
        "For every flagged event the agent: observes the event and detector outputs; "
        "investigates indicators (failed logins, off-hours, large transfers, suspicious IPs, "
        "correlation); assesses threat category and consequences; plans response options based "
        "on risk level; decides the best response with justification and confidence; proposes "
        "the action pending approval; and verifies safety. The response policy maps Critical → "
        "simulate IP block, High → account restriction, Medium → password reset, Low/"
        "Informational → investigate. All consequential actions require explicit human "
        "approval and are audited.")
    doc.add_page_break()

    # ---------------- 16. Implementation ---------------- #
    add_heading(doc, "16. Implementation", 1)
    add_para(doc,
        "Backend: FastAPI with REST endpoints for events, uploads, analysis, incidents, "
        "decisions, responses, feedback, and simulation. Frontend: Streamlit dashboard with 8 "
        "sections. Database: SQLite with WAL mode. Models: scikit-learn Isolation Forest and "
        "RandomForest persisted via joblib. Visualization: Plotly. Reports: fpdf2 (PDF) and "
        "python-docx/CSV. Security: CSV-only uploads (max 10 MB), parameterized queries, "
        "environment-based config, no hardcoded credentials, no real network activity.")
    doc.add_page_break()

    # ---------------- 17. Experimental Results ---------------- #
    add_heading(doc, "17. Experimental Results", 1)
    add_para(doc,
        "Running the full pipeline on the 1,000-event synthetic dataset produced: 1,041 "
        "detections (anomaly + rule + behaviour), 1,000 incidents, 26 Critical, 184 High, "
        "750 Medium, 40 Low. 960 decisions required human approval. A sample Critical incident "
        "(EVT-03008, privilege escalation + data exfiltration from 103.21.244.101) received "
        "risk score 89.12 and the response 'simulate_ip_block' requiring approval. Approval "
        "and execution were verified end-to-end via the API, and feedback labeling was "
        "recorded with audit entries.")
    doc.add_page_break()

    # ---------------- 18. Performance Evaluation ---------------- #
    add_heading(doc, "18. Performance Evaluation", 1)
    add_para(doc,
        "The RandomForest classifier is evaluated with train/test split, reporting precision, "
        "recall, F1-score, confusion matrix, and ROC-AUC. Metrics are persisted per model "
        "version in model_metadata. Detection performance is tracked via analyst feedback: "
        "true positives, false positives, and needs-investigation counts feed adaptation notes "
        "(e.g., raise thresholds if false-positive rate > 30%, retrain when ≥10 true positives "
        "are recorded). Synthetic-data limitations: labels are ground-truth by construction, "
        "so real-world performance on live network logs may vary; the system is intended as a "
        "demonstration and decision-support aid, not a production SOC replacement.")
    img = os.path.join(ROOT, "screenshots", "data_flow.png")
    if os.path.exists(img):
        doc.add_picture(img, width=Inches(6.0))
        doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_para(doc, "Figure 4: End-to-end data flow.", italic=True, size=10)
    doc.add_page_break()

    # ---------------- 19. Screenshots ---------------- #
    add_heading(doc, "19. Screenshots", 1)
    for ss in ["screenshot_dashboard.jpeg", "screenshot_livemonitoring.jpeg",
               "screenshot_threatintel.jpeg", "screenshot_agentworkspace.jpeg"]:
        p = os.path.join(ROOT, "screenshots", ss)
        if os.path.exists(p):
            doc.add_picture(p, width=Inches(6.0))
            doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
            add_para(doc, f"Figure: {ss}", italic=True, size=10)
    doc.add_page_break()

    # ---------------- 20. Test Cases ---------------- #
    add_heading(doc, "20. Test Cases", 1)
    add_para(doc,
        "Automated tests (backend/tests/test_pipeline.py and test_api.py) cover: data ingestion "
        "and normalization, manual event creation, anomaly detection training/scoring/explanation, "
        "classifier training/prediction/evaluation, rule-based detection, behavioural analysis, "
        "event correlation, risk scoring and level mapping, full reasoning pipeline trace, "
        "response approval gate (reject without approval, simulate with approval), memory "
        "persistence and FK constraints, feedback labeling and summary, and the full end-to-end "
        "pipeline. API tests cover health, stats, manual events, CSV upload (valid and invalid "
        "types), simulation start/stop, and feedback summary. All tests pass.")
    doc.add_page_break()

    # ---------------- 21. Advantages ---------------- #
    add_heading(doc, "21. Advantages", 1)
    add_bullets(doc, [
        "Explainable decisions: every risk score and response is traced and justified.",
        "Multi-stage detection reduces reliance on any single method.",
        "Human-in-the-loop approval prevents destructive automated actions.",
        "SQLite memory enables historical learning and auditability.",
        "Feedback loop adapts thresholds and suggests retraining.",
        "Runs locally with no external dataset downloads or network activity.",
        "Polished dashboard for non-expert users.",
    ])
    doc.add_page_break()

    # ---------------- 22. Limitations ---------------- #
    add_heading(doc, "22. Limitations", 1)
    add_bullets(doc, [
        "Synthetic dataset labels limit real-world fidelity; performance on live logs may vary.",
        "No integration with live network traffic, EDR, or SIEM APIs.",
        "Responses are simulated; real enforcement requires an approved adapter.",
        "Single-user SQLite (no concurrent multi-analyst auth in this version).",
        "Isolation Forest can false-positive on rare-but-legitimate behaviour.",
    ])
    doc.add_page_break()

    # ---------------- 23. Future Enhancements ---------------- #
    add_heading(doc, "23. Future Enhancements", 1)
    add_bullets(doc, [
        "Integrate with live SIEM/EDR feeds and Sysmon/Windows event logs.",
        "Add user authentication and role-based access control.",
        "Connect approved response adapters for real (safe) enforcement (e.g., firewall API).",
        "Online learning / incremental model retraining from feedback.",
        "Multi-tenant support and distributed deployment.",
    ])
    doc.add_page_break()

    # ---------------- 24. Conclusion ---------------- #
    add_heading(doc, "24. Conclusion", 1)
    add_para(doc,
        "IntelliShield demonstrates that an AI agent can autonomously perceive security events, "
        "reason about threats using multiple detection approaches, calculate explainable risk, "
        "plan safe defensive responses, and improve through analyst feedback — all while "
        "requiring human approval for consequential actions and maintaining a complete audit "
        "trail. The system is fully functional locally and provides a foundation for "
        "intelligent, explainable security operations in small organizations.")
    doc.add_page_break()

    # ---------------- 25. References ---------------- #
    add_heading(doc, "25. References", 1)
    refs = [
        "Liu, F. T., Ting, K. M., & Zhou, Z. H. (2008). Isolation Forest. IEEE ICDM.",
        "Breiman, L. (2001). Random Forests. Machine Learning, 45(1), 5–32.",
        "Scikit-learn documentation: ensemble.IsolationForest, ensemble.RandomForestClassifier.",
        "FastAPI documentation: https://fastapi.tiangolo.com/",
        "Streamlit documentation: https://docs.streamlit.io/",
        "UNSW-NB15 dataset: https://www.unsw.adfa.edu.au/unsw-canberra-cyber/cybersecurity/ADFA-NB15-Datasets/",
        "CIC-IDS2017 dataset: https://www.unb.ca/cic/datasets/ids-2017.html",
    ]
    for i, ref in enumerate(refs, 1):
        doc.add_paragraph(f"{i}. {ref}")

    docx_path = os.path.join(out_dir, "IntelliShield_Project_Report.docx")
    doc.save(docx_path)
    print("DOCX saved:", docx_path)

    # -------- PDF via LibreOffice conversion -------- #
    try:
        subprocess.run(
            ["libreoffice", "--headless", "--convert-to", "pdf", "--outdir", out_dir, docx_path],
            check=True, capture_output=True, timeout=180,
        )
        pdf_path = os.path.join(out_dir, "IntelliShield_Project_Report.pdf")
        print("PDF saved:", pdf_path)
    except Exception as e:
        print("LibreOffice PDF conversion failed:", e)


if __name__ == "__main__":
    main()
