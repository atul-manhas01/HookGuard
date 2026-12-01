"""HookGuard — standalone security operations dashboard. Run: streamlit run app.py"""
from __future__ import annotations

import hashlib
import time
from datetime import datetime, timedelta, timezone

import pandas as pd
import plotly.express as px
import streamlit as st

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from hookguard.detector import check_email, check_url
from hookguard.detection import get_engine, save_config
from hookguard.history import clear_history, fetch_scans, record_scan

st.set_page_config(page_title="HookGuard | Security Operations", page_icon="🛡️",
                   layout="wide", initial_sidebar_state="expanded")

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Inter:wght@400;500;600;700;800&display=swap');
:root{--bg:#080e18;--panel:#111b2a;--line:#243449;--text:#edf3fb;--muted:#91a2b8;--teal:#35d0bd;--red:#ff6474;--amber:#f4bd58;--green:#43d6a5}
html,body,[class*="css"]{font-family:Inter,sans-serif}
.stApp{background:radial-gradient(ellipse at 12% 0%,#132238 0%,var(--bg) 42%);color:var(--text)}
[data-testid="stHeader"]{background:rgba(8,14,24,.88)}
[data-testid="stSidebar"]{background:#0b1421;border-right:1px solid var(--line)}
.block-container{padding-top:1.5rem;padding-bottom:3rem;max-width:1500px}
h1,h2,h3{letter-spacing:-.035em;color:var(--text)}
p,label{color:var(--muted)}
div[data-testid="stMetric"]{background:linear-gradient(145deg,#142236,#101a29);border:1px solid var(--line);padding:16px 18px;border-radius:13px}
div[data-testid="stMetricLabel"]{color:#9aabc0;font-size:.76rem;font-weight:650;text-transform:uppercase;letter-spacing:.08em}
div[data-testid="stMetricValue"]{color:#f3f7fc;font-weight:750}
.eyebrow{color:var(--teal);font-family:'DM Mono',monospace;font-size:.72rem;letter-spacing:.14em;text-transform:uppercase}
.brand{display:flex;align-items:center;gap:11px;padding:4px 4px 22px}
.brand-mark{width:39px;height:39px;border-radius:12px;background:#123b42;color:var(--teal);display:flex;align-items:center;justify-content:center;font-size:21px;border:1px solid #1d6664}
.brand-name{color:#f2f6fb;font-weight:800;font-size:1.08rem;letter-spacing:.12em}
.brand-sub{color:#7f91a8;font-family:'DM Mono',monospace;font-size:.61rem;letter-spacing:.1em}
.status-pill{display:inline-flex;align-items:center;gap:7px;padding:6px 10px;border-radius:99px;border:1px solid #1d6659;background:#102b2b;color:#65e0bd;font-size:.72rem;font-weight:700;letter-spacing:.06em}
.status-dot{width:7px;height:7px;border-radius:50%;background:#43d6a5;box-shadow:0 0 10px #43d6a5}
.section-kicker{color:#91a2b8;font-size:.72rem;text-transform:uppercase;letter-spacing:.12em;font-weight:700;margin-bottom:8px}
.verdict{border-radius:12px;padding:15px 17px;border:1px solid var(--line);background:#121e2d}
.verdict-critical{border-color:#713b49;background:#2a1823}
.verdict-warning{border-color:#70572f;background:#292317}
.verdict-safe{border-color:#246451;background:#122921}
.muted-small{color:#8799b0;font-size:.78rem}
.mono{font-family:'DM Mono',monospace;overflow-wrap:anywhere}
div.stButton>button[kind="primary"]{background:var(--teal);color:#06201f;border:0;font-weight:800;border-radius:9px}
div.stButton>button{border-radius:9px;border-color:#34465d}
.stTextArea textarea,.stTextInput input{background:#0d1725;color:#edf3fb;border-color:#2a3b51}
div[data-testid="stDataFrame"]{border:1px solid var(--line);border-radius:10px;overflow:hidden}
hr{border-color:var(--line)}
@media(max-width:800px){.block-container{padding-left:1rem;padding-right:1rem}}
</style>
""", unsafe_allow_html=True)

VERDICT_COLORS = {"Phishing":"#ff6474","Suspicious":"#f4bd58","Safe":"#43d6a5","Unknown":"#91a2b8"}

def page_header(title: str, subtitle: str) -> None:
    left, right = st.columns([3, 1])
    with left:
        st.markdown('<div class="eyebrow">HOOKGUARD / SECURITY OPERATIONS</div>', unsafe_allow_html=True)
        st.title(title)
        st.caption(subtitle)
    with right:
        st.markdown('<div style="text-align:right;padding-top:15px"><span class="status-pill"><span class="status-dot"></span> ENGINE ONLINE</span><div class="muted-small" style="margin-top:8px">RULE ENGINE ACTIVE · LOCAL MODE</div></div>', unsafe_allow_html=True)

def verdict_class(decision: str) -> str:
    return {"Phishing":"verdict-critical","Suspicious":"verdict-warning","Safe":"verdict-safe"}.get(decision,"")

def findings_from(verdict) -> list[dict]:
    if not verdict.report:
        return []
    values = verdict.report.get("findings", [])
    return values if isinstance(values, list) else []

def get_history() -> pd.DataFrame:
    rows = fetch_scans()
    if not rows:
        return pd.DataFrame(columns=["timestamp_utc","input_type","input_sha256","decision","score","rule_count","elapsed_ms"])
    frame = pd.DataFrame(rows)
    frame["timestamp_utc"] = pd.to_datetime(frame["timestamp_utc"], utc=True, errors="coerce")
    return frame

with st.sidebar:
    st.markdown('<div class="brand"><div class="brand-mark">⌁</div><div><div class="brand-name">HOOKGUARD</div><div class="brand-sub">THREAT DETECTION PLATFORM</div></div></div>', unsafe_allow_html=True)
    page = st.radio("WORKSPACE", ["Overview","Scan Analyzer","Threat Intelligence","Scan History","Detection Rules"])
    st.divider()
    engine = get_engine()
    rules = engine.list_rules()
    enabled = sum(bool(rule["enabled"]) for rule in rules)
    st.markdown("**SYSTEM STATUS**")
    st.markdown('<span class="status-pill"><span class="status-dot"></span> OPERATIONAL</span>', unsafe_allow_html=True)
    st.caption(f"{enabled}/{len(rules)} detection rules enabled")
    st.caption("Network lookups: " + ("ENABLED" if engine.config.network.get("enabled") else "DISABLED"))
    st.divider()
    st.caption("HookGuard · Standalone edition")
    st.caption("Local processing · Privacy-first")

history = get_history()
total = len(history)
threats = int(history["decision"].isin(["Phishing","Suspicious"]).sum()) if total else 0
safe_count = int((history["decision"] == "Safe").sum()) if total else 0

if page == "Overview":
    page_header("Security Overview","Current operational view of URL and email threat analysis.")
    c1,c2,c3,c4 = st.columns(4)
    c1.metric("Total scans",f"{total:,}")
    c2.metric("Threats detected",f"{threats:,}")
    c3.metric("Safe scans",f"{safe_count:,}")
    c4.metric("Enabled rules",f"{enabled}/{len(rules)}")
    left,right = st.columns([1.65,1])
    with left:
        st.markdown('<div class="section-kicker">Detection activity</div>',unsafe_allow_html=True)
        if not history.empty:
            trend=history.copy()
            trend["day"]=trend["timestamp_utc"].dt.strftime("%b %d")
            trend=trend.groupby(["day","decision"],sort=False).size().reset_index(name="scans")
            fig=px.bar(trend,x="day",y="scans",color="decision",color_discrete_map=VERDICT_COLORS,barmode="stack")
            fig.update_layout(paper_bgcolor="rgba(0,0,0,0)",plot_bgcolor="rgba(0,0,0,0)",font_color="#a9b8ca",margin=dict(l=8,r=8,t=18,b=8),height=310,legend_title_text="",xaxis_title="",yaxis_title="Scans")
            fig.update_xaxes(showgrid=False);fig.update_yaxes(gridcolor="#26364a",zeroline=False)
            st.plotly_chart(fig,use_container_width=True)
        else:
            st.info("No scan history yet. Run your first URL or email analysis to populate the activity chart.")
    with right:
        st.markdown('<div class="section-kicker">Verdict distribution</div>',unsafe_allow_html=True)
        if total:
            dist=history["decision"].value_counts().rename_axis("verdict").reset_index(name="count")
            fig=px.pie(dist,names="verdict",values="count",hole=.72,color="verdict",color_discrete_map=VERDICT_COLORS)
            fig.update_layout(paper_bgcolor="rgba(0,0,0,0)",font_color="#a9b8ca",margin=dict(l=4,r=4,t=18,b=4),height=310,legend_title_text="")
            fig.update_traces(textposition="inside",textinfo="percent")
            st.plotly_chart(fig,use_container_width=True)
        else:
            st.info("Verdict distribution will appear after the first scan.")
    st.markdown('<div class="section-kicker">Latest security events</div>',unsafe_allow_html=True)
    if history.empty:
        st.info("Recent detections will appear here. History stores metadata only, not raw URLs or messages.")
    else:
        view=history.head(8).copy()
        view["timestamp_utc"]=view["timestamp_utc"].dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        view["Fingerprint"]=view["input_sha256"].str[:12]
        view=view.rename(columns={"timestamp_utc":"Timestamp","input_type":"Type","decision":"Verdict","score":"Risk score","rule_count":"Findings","elapsed_ms":"Duration (ms)"})
        st.dataframe(view[["Timestamp","Type","Verdict","Risk score","Findings","Duration (ms)","Fingerprint"]],use_container_width=True,hide_index=True)

elif page == "Scan Analyzer":
    page_header("Scan Analyzer","Inspect suspicious URLs and email content using HookGuard's existing detection engine.")
    kind=st.radio("Analysis type",["URL","Email / Message"],horizontal=True,key="scan_kind")
    raw=st.text_area("Input for analysis",height=190,placeholder="https://example.com/login" if kind=="URL" else "Paste email headers and message body here...",key="scan_input",help="Processed locally. History stores only a SHA-256 fingerprint and scan metadata.")
    run=st.button("▶  Analyze input",type="primary",use_container_width=False)
    st.caption("Network lookups remain disabled unless explicitly enabled in Detection Rules.")
    if run:
        if not raw.strip():
            st.warning("Enter a URL or email/message before starting analysis.")
        elif len(raw)>2_000_000:
            st.error("Input exceeds the dashboard's 2 MB safety limit.")
        else:
            started=time.perf_counter()
            try:
                with st.spinner("Running detection rules and available AI analysis..."):
                    verdict=check_url(raw) if kind=="URL" else check_email(raw)
                elapsed=(time.perf_counter()-started)*1000
                findings=findings_from(verdict)
                record_scan(kind,raw,verdict.decision,verdict.score,len(findings),elapsed)
                st.session_state["last_scan"]={"kind":kind,"verdict":verdict,"elapsed_ms":elapsed,"fingerprint":hashlib.sha256(raw.encode("utf-8",errors="replace")).hexdigest()}
                st.success("Analysis completed and metadata saved to local history.")
            except Exception as exc:
                st.error(f"Analysis failed: {type(exc).__name__}: {exc}")
    result=st.session_state.get("last_scan")
    if result:
        verdict=result["verdict"]; findings=findings_from(verdict)
        st.divider()
        st.markdown('<div class="section-kicker">Analysis result</div>',unsafe_allow_html=True)
        color=VERDICT_COLORS.get(verdict.decision,"#edf3fb")
        st.markdown(f'<div class="verdict {verdict_class(verdict.decision)}"><div class="muted-small">FINAL VERDICT</div><div style="font-size:1.8rem;font-weight:800;color:{color}">{verdict.decision.upper()}</div><div class="muted-small">Risk score: {verdict.score:.3f} / 1.000 · {len(findings)} findings · {result["elapsed_ms"]:.0f} ms</div></div>',unsafe_allow_html=True)
        m1,m2,m3=st.columns(3)
        m1.metric("Rule score",f"{verdict.rule_score:.3f}" if verdict.rule_score is not None else "N/A")
        m2.metric("AI probability",f"{verdict.model_probability:.1%}" if verdict.model_probability is not None else "Not available")
        m3.metric("Analysis time",f'{result["elapsed_ms"]:.0f} ms')
        st.markdown("**Why this was flagged**")
        if findings:
            for item in findings:
                hard=f" · HARD RULE: {item.get('floor')}" if item.get("floor") else ""
                with st.expander(f"{item.get('title','Detection finding')} · {item.get('rule_id','unknown')}{hard}"):
                    st.write(item.get("detail","No additional detail supplied."))
                    st.caption(f"Category: {item.get('category','—')} · Points: {item.get('points',0)} · Code: {item.get('code','—')}")
                    if item.get("evidence"):
                        st.code(str(item["evidence"]),language="text")
        else:
            st.info("No detection rule findings were returned.")
        with st.expander("Full analysis notes"):
            for reason in verdict.reasons: st.text(reason)
        st.caption(f"Input fingerprint: {result['fingerprint'][:20]}… · Raw input is not written to scan history.")

elif page == "Threat Intelligence":
    page_header("Threat Intelligence","Explore trends and outcomes from the local scan history.")
    if history.empty:
        st.info("Threat analytics will populate after you run scans.")
    else:
        window=st.selectbox("Time window",["24 hours","7 days","30 days","All history"],index=1)
        now=datetime.now(timezone.utc)
        cutoff={"24 hours":now-timedelta(hours=24),"7 days":now-timedelta(days=7),"30 days":now-timedelta(days=30)}
        scoped=history if window=="All history" else history[history["timestamp_utc"]>=cutoff[window]]
        a,b,c=st.columns(3)
        a.metric("Scans in window",len(scoped))
        b.metric("Threat verdicts",int(scoped["decision"].isin(["Phishing","Suspicious"]).sum()))
        c.metric("Mean risk score",f"{scoped['score'].mean():.3f}" if len(scoped) else "—")
        types=scoped.groupby("input_type").size().reset_index(name="scans")
        fig=px.bar(types,x="input_type",y="scans",color="input_type",color_discrete_sequence=["#35d0bd","#76a9ff"])
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)",plot_bgcolor="rgba(0,0,0,0)",font_color="#a9b8ca",margin=dict(l=8,r=8,t=15,b=8),xaxis_title="",yaxis_title="Scans",showlegend=False)
        st.plotly_chart(fig,use_container_width=True)
        st.markdown("**Detection outcomes**")
        outcomes=scoped["decision"].value_counts().rename_axis("Verdict").reset_index(name="Scans")
        st.dataframe(outcomes,use_container_width=True,hide_index=True)

elif page == "Scan History":
    page_header("Scan History","Search and filter locally stored scan metadata. Raw input is never persisted.")
    if history.empty:
        st.info("No saved scans yet.")
    else:
        f1,f2,f3=st.columns([1,1,1.2])
        type_filter=f1.selectbox("Input type",["All","URL","Email / Message"])
        verdict_filter=f2.selectbox("Verdict",["All","Phishing","Suspicious","Safe","Unknown"])
        search=f3.text_input("Search fingerprint",placeholder="Fingerprint prefix")
        scoped=history.copy()
        if type_filter!="All": scoped=scoped[scoped["input_type"]==type_filter]
        if verdict_filter!="All": scoped=scoped[scoped["decision"]==verdict_filter]
        if search.strip(): scoped=scoped[scoped["input_sha256"].str.startswith(search.strip().lower())]
        view=scoped.copy()
        view["timestamp_utc"]=view["timestamp_utc"].dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        view["input_sha256"]=view["input_sha256"].str[:16]
        view=view.rename(columns={"timestamp_utc":"Timestamp","input_type":"Type","input_sha256":"Fingerprint","decision":"Verdict","score":"Risk score","rule_count":"Findings","elapsed_ms":"Duration (ms)"})
        st.caption(f"{len(scoped)} matching scans")
        st.dataframe(view[["Timestamp","Type","Fingerprint","Verdict","Risk score","Findings","Duration (ms)"]],use_container_width=True,hide_index=True)
        if st.button("Delete all local scan history"):
            count=clear_history();st.session_state.pop("last_scan",None)
            st.success(f"Deleted {count} scan records.");st.rerun()

elif page == "Detection Rules":
    page_header("Detection Rules","Manage the existing detection engine and privacy-sensitive network checks.")
    engine=get_engine(); cfg=engine.config
    st.markdown("### Detection sensitivity")
    sensitivity=st.selectbox("Sensitivity profile",["low","balanced","high"],index=["low","balanced","high"].index(cfg.data["sensitivity"]))
    if sensitivity!=cfg.data["sensitivity"] and st.button("Apply sensitivity profile",type="primary"):
        updated=cfg.with_changes({"sensitivity":sensitivity});save_config(updated);engine.set_config(updated)
        st.success("Sensitivity profile saved.");st.rerun()
    st.divider();st.markdown("### Rule controls")
    st.caption("Changes are validated and saved to this project's config/detection_rules.json.")
    rules=engine.list_rules()
    for category,label in [("url","URL detection rules"),("email","Email detection rules")]:
        subset=[r for r in rules if r["category"]==category]
        with st.expander(f"{label} · {sum(r['enabled'] for r in subset)}/{len(subset)} enabled",expanded=(category=="url")):
            for rule in subset:
                cols=st.columns([2.2,.8,2.8])
                cols[0].markdown(f"**{rule['name']}**  \\n`{rule['id']}`")
                cols[2].caption(rule["description"])
                state=cols[1].toggle("Enabled",value=rule["enabled"],key=f"rule_{rule['id']}")
                if state!=rule["enabled"]:
                    try:
                        updated=engine.config.with_rule_enabled(rule["id"],state)
                        save_config(updated);engine.set_config(updated)
                        st.toast(f"{rule['name']} {'enabled' if state else 'disabled'}");st.rerun()
                    except Exception as exc: st.error(f"Could not update rule: {exc}")
    st.divider();st.markdown("### Network lookups")
    st.warning("Network lookups can send selected indicators to external services. Keep them disabled unless needed.")
    net=engine.config.network
    net_enabled=st.toggle("Allow outbound network lookups",value=bool(net.get("enabled",False)))
    n1,n2,n3=st.columns(3)
    short=n1.toggle("Expand URL shorteners",value=bool(net.get("expand_shorteners",False)),disabled=not net_enabled)
    tls=n2.toggle("TLS certificate probe",value=bool(net.get("tls_probe",False)),disabled=not net_enabled)
    age=n3.toggle("Domain age / RDAP",value=bool(net.get("domain_age",False)),disabled=not net_enabled)
    if st.button("Save network settings"):
        updated=engine.config.with_changes({"network":{"enabled":net_enabled,"expand_shorteners":short,"tls_probe":tls,"domain_age":age}})
        save_config(updated);engine.set_config(updated);st.success("Network settings saved.");st.rerun()
    st.divider();st.markdown("### Local data management")
    st.caption("SQLite database: data/hookguard_history.sqlite3 · Stores UTC time, type, SHA-256 fingerprint, verdict and performance metadata.")
    if st.button("Purge scan history"):
        count=clear_history();st.success(f"Purged {count} records.")

st.markdown("---")
st.caption("HookGuard is a decision-support tool, not a guarantee of safety. Verify critical messages through a trusted channel.")
