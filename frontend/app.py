"""IntelliShield Streamlit frontend."""

from __future__ import annotations

import json

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from streamlit_autorefresh import st_autorefresh

from frontend.components import api

API_BASE = "http://127.0.0.1:8001"

st.set_page_config(page_title="IntelliShield", page_icon="\U0001F6E1",
                   layout="wide", initial_sidebar_state="expanded")

# --------------------------------------------------------------------------- #
# Theme / CSS
# --------------------------------------------------------------------------- #
DARK_CSS = """
<style>
:root { --accent: #00f2ff; --bg: #0b0e14; --card: #121723; --text: #e8eef7;
        --muted: #8b97a8; --danger: #ff4d4d; --ok: #2ecc71; --warn: #f1c40f; }
html, body, [data-testid="stAppViewContainer"] { background: var(--bg) !important;
    color: var(--text); }
[data-testid="stSidebar"] { background: #0f1420 !important; }
h1, h2, h3 { color: var(--accent); }
.metric-card { background: var(--card); border: 1px solid #1f2a3a;
    border-radius: 10px; padding: 16px; text-align: center; }
.metric-card .big { font-size: 28px; font-weight: 700; color: var(--accent); }
.metric-card .lbl { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 1px; }
.badge { display:inline-block; padding: 2px 8px; border-radius: 8px; font-size: 11px;
    font-weight: 700; text-transform: uppercase; letter-spacing: 0.5px; }
.badge-critical { background: #7a0000; color: #ffb3b3; }
.badge-high { background: #8a3a00; color: #ffd2a6; }
.badge-medium { background: #6b5300; color: #ffe082; }
.badge-low { background: #1d3a1d; color: #a5d6a7; }
.badge-info { background: #1a2a3a; color: #80cbc4; }
.stButton>button { background: var(--card); color: var(--text); border: 1px solid var(--accent); border-radius: 6px; }
.stButton>button:hover { background: #161d2c; }
.stDataFrame, .stTable { background: var(--card); }
div[data-baseweb="input"] input { background: #0f1420; color: var(--text); }
</style>
"""
st.markdown(DARK_CSS, unsafe_allow_html=True)

# --------------------------------------------------------------------------- #
# Sidebar navigation
# --------------------------------------------------------------------------- #
PAGES = [
    "Dashboard",
    "Live Monitoring",
    "Threat Intelligence",
    "AI Agent Workspace",
    "Incident Investigation",
    "Analytics",
    "Agent Memory",
    "Reports",
]

st.sidebar.markdown("## \U0001F6E1 IntelliShield")
st.sidebar.caption("Autonomous Threat Detection & Response")
choice = st.sidebar.radio("Navigation", PAGES, index=0)
st.sidebar.divider()

# Auto-refresh toggle for live monitoring
if "live_on" not in st.session_state:
    st.session_state.live_on = False
if st.session_state.live_on:
    st_autorefresh(interval=3000, key="liverefresh")

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def risk_badge(level: str) -> str:
    level = (level or "").lower()
    cls = {"critical": "badge-critical", "high": "badge-high",
           "medium": "badge-medium", "low": "badge-low"}.get(level, "badge-info")
    return f'<span class="badge {cls}">{level.upper()}</span>'


def show_error(res):
    if isinstance(res, dict) and res.get("error"):
        st.error(res["error"])
        return True
    return False


# =========================================================================== #
# DASHBOARD
# =========================================================================== #
def page_dashboard():
    st.title("Dashboard")
    st.caption("Security operations overview")

    stats = api.stats()
    if show_error(stats):
        return

    c1, c2, c3, c4, c5 = st.columns(5)
    cards = [
        ("Events Analyzed", stats.get("total_events", 0)),
        ("Threats Detected", stats.get("total_detections", 0)),
        ("Critical Incidents", stats.get("open_incidents", 0)),
        ("Resolved", stats.get("resolved_incidents", 0)),
        ("Feedback", stats.get("total_feedback", 0)),
    ]
    for col, (label, value) in zip(c1, cards[:1]) if False else zip([c1, c2, c3, c4, c5], cards):
        with col:
            st.markdown(
                f'<div class="metric-card"><div class="big">{value}</div>'
                f'<div class="lbl">{label}</div></div>', unsafe_allow_html=True)

    st.divider()
    col1, col2 = st.columns(2)
    with col1:
        st.subheader("Recent Security Activity")
        ev = api.events(limit=15)
        if not show_error(ev) and ev.get("events"):
            df = pd.DataFrame(ev["events"])
            show = df[["timestamp", "source_ip", "category", "label", "port"]].copy()
            show["timestamp"] = pd.to_datetime(show["timestamp"]).dt.strftime("%m-%d %H:%M")
            st.dataframe(show, use_container_width=True, hide_index=True)
        else:
            st.info("No events yet. Upload a CSV or start simulation.")
    with col2:
        st.subheader("Threat Distribution (by label)")
        ev = api.events(limit=5000)
        if not show_error(ev) and ev.get("events"):
            df = pd.DataFrame(ev["events"])
            vc = df["label"].value_counts().reset_index()
            vc.columns = ["label", "count"]
            fig = px.pie(vc, values="count", names="label", hole=0.4,
                         color_discrete_sequence=px.colors.sequential.Blues_r)
            fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                              font=dict(color="#e8eef7"))
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No data")

    st.divider()
    st.subheader("Quick Actions")
    b1, b2, b3 = st.columns(3)
    with b1:
        if st.button("Run Analysis Pipeline"):
            with st.spinner("Analyzing..."):
                res = api.analyze()
            if show_error(res):
                st.error("Analysis failed")
            else:
                st.success(f"Analyzed {res.get('events_analyzed')} events, "
                           f"{len(res.get('incidents', []))} incidents created.")
    with b2:
        if st.button("Start Simulation"):
            r = api.sim_start()
            st.write(r)
    with b3:
        if st.button("Stop Simulation"):
            r = api.sim_stop()
            st.write(r)


# =========================================================================== #
# LIVE MONITORING
# =========================================================================== #
def page_live_monitoring():
    st.title("Live Monitoring")
    st.caption("Simulated real-time security events")

    c1, c2, c3 = st.columns([2, 1, 1])
    with c1:
        st.write(f"Simulation running: **{st.session_state.live_on}**")
    with c2:
        if st.button("Start"):
            api.sim_start(); st.session_state.live_on = True
    with c3:
        if st.button("Stop"):
            api.sim_stop(); st.session_state.live_on = False

    status = api.sim_status()
    if not show_error(status):
        st.metric("Events Generated", status.get("generated", 0))

    st.subheader("Recent Stream Events")
    recent = status.get("recent", []) if not show_error(status) else []
    if recent:
        df = pd.DataFrame(recent)
        show_cols = [c for c in ["timestamp", "source_ip", "category",
                                 "threat_category", "label"] if c in df.columns]
        st.dataframe(df[show_cols], use_container_width=True, hide_index=True)
    else:
        st.info("No stream events yet. Start the simulation.")

    st.divider()
    st.subheader("Inject Manual Event")
    with st.form("inject"):
        col1, col2, col3 = st.columns(3)
        with col1:
            src = st.text_input("Source IP", "45.9.148.120")
            cat = st.selectbox("Category", ["failed_login", "login", "connection",
                                            "data_transfer", "privilege_escalation"])
        with col2:
            tc = st.text_input("Threat Category", "brute_force")
            lbl = st.selectbox("Label", ["suspicious", "normal", "malicious"])
            fail = st.number_input("Failed Attempts", 0, 50, 6)
        with col3:
            hour = st.number_input("Login Hour", 0, 23, 3)
            port = st.number_input("Port", 1, 65535, 22)
            bo = st.number_input("Bytes Out", 0, 10000000, 1000)
        if st.form_submit_button("Inject"):
            ev = {"source_ip": src, "category": cat, "threat_category": tc,
                  "label": lbl, "failed_attempts": int(fail), "login_hour": int(hour),
                  "bytes_out": int(bo), "port": int(port)}
            r = api.sim_inject(ev)
            if show_error(r): st.error("Inject failed")
            else: st.success("Event injected")


# =========================================================================== #
# THREAT INTELLIGENCE
# =========================================================================== #
def page_threat_intelligence():
    st.title("Threat Intelligence")
    st.caption("Detected threats with risk scores and investigation status")

    det = api.detections()
    if show_error(det):
        return
    rows = det.get("detections", [])
    if not rows:
        st.info("No detections. Run the analysis pipeline first.")
        return
    df = pd.DataFrame(rows)
    st.metric("Total Detections", len(df))

    st.subheader("Detection Details")
    show_cols = [c for c in ["event_id", "detector_name", "score",
                             "confidence", "severity", "detected_at"] if c in df.columns]
    st.dataframe(df[show_cols], use_container_width=True, hide_index=True)

    st.divider()
    st.subheader("Detections by Severity")
    if "severity" in df.columns:
        vc = df["severity"].value_counts().reset_index()
        vc.columns = ["severity", "count"]
        fig = px.bar(vc, x="severity", y="count", color="severity",
                     color_discrete_map={"critical": "#ff4d4d", "high": "#ff8c42",
                                         "medium": "#f1c40f", "low": "#2ecc71",
                                         "informational": "#00f2ff"})
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                          font=dict(color="#e8eef7"))
        st.plotly_chart(fig, use_container_width=True)


# =========================================================================== #
# AI AGENT WORKSPACE
# =========================================================================== #
def page_agent_workspace():
    st.title("AI Agent Workspace")
    st.caption("Submit an event and view the full agent reasoning pipeline")

    incs = api.incidents()
    if show_error(incs):
        return
    incidents = incs.get("incidents", [])
    if not incidents:
        st.info("No incidents. Upload data and run analysis first.")
        return

    options = {f"{i['incident_id']} - {i['threat_category']} ({i['risk_level']})": i
               for i in incidents}
    pick = st.selectbox("Select an incident to investigate", list(options.keys()))
    inc = options[pick]
    detail = api.incident_detail(inc["incident_id"])
    if show_error(detail):
        return

    st.divider()
    st.subheader("Incident Overview")
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Incident ID", inc["incident_id"])
    c2.metric("Risk Level", inc["risk_level"])
    c3.metric("Risk Score", f"{inc['risk_score']}/100")
    c4.metric("Status", inc["status"])

    st.write(f"**Event:** {inc['event_id']}  |  **Threat:** {inc['threat_type'] if 'threat_type' in inc else inc['threat_category']}")
    st.write(f"**Description:** {inc.get('description', '')}")

    # Reasoning trace
    reasoning = None
    for r in detail.get("reasoning", []) if "reasoning" in detail else []:
        if r.get("event_id") == inc["event_id"]:
            reasoning = r
    # Fallback: get from /api/analyze reasoning not stored per-incident; use investigations
    invs = detail.get("investigations", [])
    st.divider()
    st.subheader("Agent Reasoning Trace")
    if reasoning:
        with st.expander("Observation", expanded=True):
            for o in reasoning.get("observations", []):
                st.write("\u2022 " + o)
        with st.expander("Investigation / Evidence", expanded=True):
            for ind in reasoning.get("indicators", []):
                st.write("\u2022 " + ind)
        c1, c2 = st.columns(2)
        with c1:
            st.markdown("**Threat Category:** " + reasoning.get("threat_category", ""))
            st.markdown("**Threat Type:** " + reasoning.get("threat_type", ""))
        with c2:
            st.markdown("**Risk Score:** " + str(reasoning.get("risk_score")) + "/100")
            st.markdown("**Risk Level:** " + reasoning.get("risk_level", ""))
        st.markdown("**Potential Consequences:**")
        for cons in reasoning.get("consequences", []):
            st.write("\u2022 " + cons)

        st.divider()
        st.subheader("Response Plan")
        st.markdown(f"**Selected:** {reasoning.get('selected_response', {}).get('action', '')}")
        st.markdown(f"**Justification:** {reasoning.get('justification', '')}")
        st.markdown(f"**Confidence:** {reasoning.get('confidence', 0)}")

        st.markdown("**Risk Component Breakdown:**")
        comps = reasoning.get("risk_components", [])
        if comps:
            cdf = pd.DataFrame(comps)
            fig = px.bar(cdf, x="name", y="contribution",
                         color="name",
                         color_discrete_map={"severity": "#ff4d4d", "anomaly": "#00f2ff",
                                             "frequency": "#f1c40f", "impact": "#ff8c42",
                                             "confidence": "#2ecc71", "history": "#9b59b6"})
            fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                              font=dict(color="#e8eef7"), showlegend=False,
                              xaxis_title="Component", yaxis_title="Contribution to score")
            st.plotly_chart(fig, use_container_width=True)

        st.divider()
        st.subheader("Full Reasoning Pipeline (trace)")
        for t in reasoning.get("trace", []):
            with st.expander(t["step"].title(), expanded=False):
                st.json(t["content"])
    elif invs:
        st.info("Reasoning trace not stored for this incident. Investigation steps below.")
        for iv in invs:
            st.write(f"**{iv['step']}:** {iv['content'][:300]}")
    else:
        st.info("No reasoning data available.")

    # Decision & approval
    st.divider()
    st.subheader("Proposed Response & Approval")
    decs = detail.get("decisions", [])
    if decs:
        dec = decs[-1]
        st.write(f"**Proposed action:** {dec['proposed_action']} ({dec['action_type']})")
        st.write(f"**Rationale:** {dec.get('rationale', '')}")
        st.write(f"**Requires approval:** {bool(dec['requires_approval'])}")
        st.write(f"**Current approved:** {dec['approved']}")
        col1, col2 = st.columns(2)
        with col1:
            if st.button("Approve", key=f"ap_{dec['id']}"):
                r = api.approve_decision(dec["id"], True)
                st.write(r); st.experimental_rerun()
        with col2:
            if st.button("Reject", key=f"rj_{dec['id']}"):
                r = api.approve_decision(dec["id"], False)
                st.write(r); st.experimental_rerun()
    else:
        st.info("No decision recorded yet.")


# =========================================================================== #
# INCIDENT INVESTIGATION
# =========================================================================== #
def page_incident_investigation():
    st.title("Incident Investigation")
    st.caption("Open incidents, inspect related events, approve or reject actions")

    incs = api.incidents()
    if show_error(incs):
        return
    incidents = incs.get("incidents", [])
    if not incidents:
        st.info("No incidents yet.")
        return

    for inc in incidents:
        with st.container(border=True):
            c1, c2, c3, c4 = st.columns([3, 2, 2, 2])
            c1.markdown(f"**{inc['incident_id']}** - {inc['threat_category']}")
            c2.markdown(risk_badge(inc["risk_level"]), unsafe_allow_html=True)
            c3.metric("Score", f"{inc['risk_score']}")
            c4.markdown(f"Status: {inc['status']}")
            st.caption(inc.get("description", "")[:200])

            detail = api.incident_detail(inc["incident_id"])
            if not show_error(detail):
                with st.expander("Investigation steps & decisions"):
                    for iv in detail.get("investigations", []):
                        st.write(f"**{iv['step']}:** {iv['content'][:250]}")
                    for d in detail.get("decisions", []):
                        st.write(f"Decision: {d['proposed_action']} - approved: {d['approved']}")

            col1, col2, col3 = st.columns(3)
            new_status = col1.selectbox("Status", ["open", "investigating", "resolved", "closed"],
                                        index=["open", "investigating", "resolved", "closed"].index(inc["status"]),
                                        key=f"st_{inc['incident_id']}")
            if col1.button("Update", key=f"upd_{inc['incident_id']}"):
                r = api.update_incident_status(inc["incident_id"], new_status)
                st.write(r); st.experimental_rerun()

            decs = detail.get("decisions", []) if not show_error(detail) else []
            pending = [d for d in decs if d["approved"] is None]
            if pending:
                d = pending[0]
                col2.write(f"**Pending:** {d['proposed_action']}")
                if col2.button("Approve", key=f"ap2_{d['id']}"):
                    api.approve_decision(d["id"], True)
                    st.experimental_rerun()
                if col2.button("Reject", key=f"rj2_{d['id']}"):
                    api.approve_decision(d["id"], False)
                    st.experimental_rerun()

                if col3.button("Execute Response", key=f"ex_{d['id']}"):
                    r = api.execute_response(d["id"], True)
                    st.write(r)
                    st.experimental_rerun()


# =========================================================================== #
# ANALYTICS
# =========================================================================== #
def page_analytics():
    st.title("Analytics")
    st.caption("Detection performance and threat trends")

    ev = api.events(limit=5000)
    det = api.detections()
    fb = api.feedback_summary()

    if not show_error(ev) and ev.get("events"):
        df = pd.DataFrame(ev["events"])
        st.subheader("Events Over Time")
        df["ts"] = pd.to_datetime(df["timestamp"])
        df["date"] = df["ts"].dt.date
        tc = df.groupby("date").size().reset_index(name="count")
        fig = px.line(tc, x="date", y="count", markers=True)
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                          font=dict(color="#e8eef7"))
        st.plotly_chart(fig, use_container_width=True)

        st.subheader("Events by Category")
        vc = df["category"].value_counts().reset_index()
        vc.columns = ["category", "count"]
        fig = px.bar(vc, x="category", y="count", color="category",
                     color_discrete_sequence=px.colors.sequential.Blues_r)
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                          font=dict(color="#e8eef7"), showlegend=False)
        st.plotly_chart(fig, use_container_width=True)

    st.divider()
    st.subheader("Detection Performance")
    if not show_error(fb):
        c1, c2, c3 = st.columns(3)
        c1.metric("True Positives", fb.get("true_positives", 0))
        c2.metric("False Positives", fb.get("false_positives", 0))
        c3.metric("Total Feedback", fb.get("total_feedback", 0))

    if not show_error(det) and det.get("detections"):
        ddf = pd.DataFrame(det["detections"])
        st.subheader("Detection Confidence Distribution")
        fig = px.histogram(ddf, x="confidence", nbins=20)
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                          font=dict(color="#e8eef7"))
        st.plotly_chart(fig, use_container_width=True)


# =========================================================================== #
# AGENT MEMORY
# =========================================================================== #
def page_agent_memory():
    st.title("Agent Memory")
    st.caption("Historical events, decisions, and analyst feedback")

    fb = api.feedback_summary()
    st.subheader("Analyst Feedback")
    if not show_error(fb):
        c1, c2, c3 = st.columns(3)
        c1.metric("True Positive", fb.get("true_positives", 0))
        c2.metric("False Positive", fb.get("false_positives", 0))
        c3.metric("Needs Investigation", fb.get("needs_investigation", 0))

    st.divider()
    st.subheader("Recent Events (Memory)")
    ev = api.events(limit=100)
    if not show_error(ev) and ev.get("events"):
        df = pd.DataFrame(ev["events"])
        show_cols = [c for c in ["event_id", "timestamp", "source_ip",
                                 "category", "threat_category", "label"] if c in df.columns]
        st.dataframe(df[show_cols], use_container_width=True, hide_index=True)

    st.divider()
    st.subheader("Submit Feedback on a Detection")
    det = api.detections()
    if not show_error(det) and det.get("detections"):
        ddf = pd.DataFrame(det["detections"])
        opts = {f"{r['event_id']} - {r['detector_name']}": r for _, r in ddf.iterrows()}
        pick = st.selectbox("Select detection", list(opts.keys()))
        detrec = opts[pick]
        label = st.selectbox("Label", ["true_positive", "false_positive", "needs_investigation"])
        comment = st.text_input("Comment")
        analyst = st.text_input("Analyst", "analyst1")
        if st.button("Submit Feedback"):
            r = api.submit_feedback(int(detrec["id"]), str(detrec["event_id"]),
                                    label, analyst, comment)
            if show_error(r): st.error("Feedback failed")
            else:
                st.success("Feedback recorded"); st.experimental_rerun()
    else:
        st.info("No detections to label.")


# =========================================================================== #
# REPORTS
# =========================================================================== #
def page_reports():
    st.title("Reports")
    st.caption("Generate downloadable incident reports (CSV and PDF)")

    incs = api.incidents()
    if show_error(incs):
        return
    incidents = incs.get("incidents", [])
    if not incidents:
        st.info("No incidents to report.")
        return

    opts = {f"{i['incident_id']} - {i['threat_category']}": i["incident_id"]
            for i in incidents}
    pick = st.selectbox("Select incident", list(opts.keys()))
    inc_id = opts[pick]

    detail = api.incident_detail(inc_id)
    if show_error(detail):
        return

    inc = detail["incident"]
    st.subheader(f"Incident Report - {inc_id}")
    st.write(f"**Event:** {inc['event_id']}")
    st.write(f"**Threat:** {inc['threat_category']} - {inc.get('description','')[:200]}")
    st.write(f"**Risk:** {inc['risk_level']} ({inc['risk_score']}/100)")
    st.write(f"**Status:** {inc['status']}")
    st.write(f"**Created:** {inc.get('created_at','')}")

    import io, base64
    # CSV report
    rows = []
    rows.append(["Field", "Value"])
    rows.append(["Incident ID", inc_id])
    rows.append(["Event ID", inc.get("event_id", "")])
    rows.append(["Threat Category", inc.get("threat_category", "")])
    rows.append(["Risk Level", inc.get("risk_level", "")])
    rows.append(["Risk Score", inc.get("risk_score", "")])
    rows.append(["Status", inc.get("status", "")])
    rows.append(["Created", inc.get("created_at", "")])
    csv_buf = io.StringIO()
    import csv
    w = csv.writer(csv_buf)
    w.writerows(rows)
    csv_bytes = csv_buf.getvalue().encode()
    b64 = base64.b64encode(csv_bytes).decode()
    st.download_button("Download CSV Report", data=csv_bytes,
                       file_name=f"incident_{inc_id}.csv", mime="text/csv")

    # PDF report
    try:
        from fpdf import FPDF
        pdf = FPDF()
        pdf.add_page()
        pdf.set_font("Arial", "B", 16)
        pdf.set_text_color(0, 242, 255)
        pdf.cell(0, 10, "IntelliShield Incident Report", ln=True)
        pdf.set_font("Arial", "", 12)
        pdf.set_text_color(200, 200, 200)
        pdf.cell(0, 8, f"Incident ID: {inc_id}", ln=True)
        pdf.cell(0, 8, f"Event ID: {inc.get('event_id','')}", ln=True)
        pdf.cell(0, 8, f"Threat Category: {inc.get('threat_category','')}", ln=True)
        pdf.cell(0, 8, f"Risk Level: {inc.get('risk_level','')} ({inc.get('risk_score','')}/100)", ln=True)
        pdf.cell(0, 8, f"Status: {inc.get('status','')}", ln=True)
        pdf.cell(0, 8, f"Description: {inc.get('description','')[:300]}", ln=True)
        pdf.ln(6)
        pdf.set_font("Arial", "B", 13)
        pdf.cell(0, 8, "Investigation Steps", ln=True)
        pdf.set_font("Arial", "", 11)
        for iv in detail.get("investigations", []):
            pdf.multi_cell(0, 7, f"- {iv['step']}: {iv['content'][:200]}")
        pdf.ln(6)
        pdf.set_font("Arial", "B", 13)
        pdf.cell(0, 8, "Decisions", ln=True)
        pdf.set_font("Arial", "", 11)
        for d in detail.get("decisions", []):
            pdf.multi_cell(0, 7, f"- {d['proposed_action']} ({d['action_type']}): approved={d['approved']}")
        pdf_bytes = pdf.output(dest="S").encode("latin-1")
        st.download_button("Download PDF Report", data=pdf_bytes,
                           file_name=f"incident_{inc_id}.pdf", mime="application/pdf")
    except Exception as exc:
        st.warning(f"PDF generation unavailable: {exc}")


# --------------------------------------------------------------------------- #
# Router
# --------------------------------------------------------------------------- #
if choice == "Dashboard":
    page_dashboard()
elif choice == "Live Monitoring":
    page_live_monitoring()
elif choice == "Threat Intelligence":
    page_threat_intelligence()
elif choice == "AI Agent Workspace":
    page_agent_workspace()
elif choice == "Incident Investigation":
    page_incident_investigation()
elif choice == "Analytics":
    page_analytics()
elif choice == "Agent Memory":
    page_agent_memory()
elif choice == "Reports":
    page_reports()

st.sidebar.divider()
st.sidebar.caption(f"API: {API_BASE}")
