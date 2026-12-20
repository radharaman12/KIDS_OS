"""
Kernel-Level & Host Intrusion Detection System (KIDS)
Real-time security monitoring dashboard built with Streamlit, psutil, SQLite, and scikit-learn.
"""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import altair as alt
import pandas as pd
import streamlit as st

from database import AlertStorage
from detector import PROJECT_ROOT, DetectionEngine, load_rules_config
from monitor import CSVReplayCollector, LiveHostCollector, SimulationCollector

# ─── Custom Dark Theme CSS ───────────────────────────────────────────────────
DARK_THEME_CSS = """
<style>
/* ── Import fonts ── */
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@400;500;600;700&family=Exo+2:wght@300;400;600;700&display=swap');

/* ── Root variables ── */
:root {
    --bg-primary:    #080d14;
    --bg-secondary:  #0d1520;
    --bg-card:       #0f1c2d;
    --bg-card2:      #0a1526;
    --accent-green:  #00ff88;
    --accent-cyan:   #00d4ff;
    --accent-red:    #ff3355;
    --accent-yellow: #ffcc00;
    --accent-orange: #ff6a00;
    --text-primary:  #e2eaf5;
    --text-muted:    #7a9ab8;
    --border:        #1a3050;
    --glow-green:    0 0 12px rgba(0,255,136,0.4);
    --glow-red:      0 0 12px rgba(255,51,85,0.5);
    --glow-cyan:     0 0 12px rgba(0,212,255,0.4);
}

/* ── Global base ── */
html, body, [data-testid="stAppViewContainer"] {
    background-color: var(--bg-primary) !important;
    color: var(--text-primary) !important;
    font-family: 'Exo 2', sans-serif !important;
}

/* ── Sidebar ── */
[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #060c14 0%, #0a1220 100%) !important;
    border-right: 1px solid var(--border) !important;
}
[data-testid="stSidebar"] * { color: var(--text-primary) !important; }

/* ── Headings ── */
h1, h2, h3, .stMarkdown h1, .stMarkdown h2, .stMarkdown h3 {
    font-family: 'Rajdhani', sans-serif !important;
    letter-spacing: 2px !important;
}

/* ── Metric cards ── */
[data-testid="stMetric"], [data-testid="metric-container"] {
    background: var(--bg-card) !important;
    border: 1px solid var(--border) !important;
    border-radius: 8px !important;
    padding: 14px 16px !important;
}
[data-testid="stMetricValue"] {
    font-family: 'Share Tech Mono', monospace !important;
    font-size: 1.65rem !important;
}

/* ── Charts background ── */
[data-testid="stArrowVegaLiteChart"], .stPlotlyChart,
[data-testid="stArrowAltairChart"], [data-testid="stVegaLiteChart"] {
    background: var(--bg-card) !important;
    border-radius: 8px !important;
    border: 1px solid var(--border) !important;
    padding: 8px !important;
}

/* ── Dataframe ── */
[data-testid="stDataFrame"] {
    background: var(--bg-card) !important;
    border: 1px solid var(--border) !important;
    border-radius: 8px !important;
}

/* ── Buttons ── */
.stButton > button, .stDownloadButton > button {
    background: transparent !important;
    border: 1px solid var(--accent-cyan) !important;
    color: var(--accent-cyan) !important;
    font-family: 'Rajdhani', sans-serif !important;
    font-weight: 600 !important;
    letter-spacing: 1px !important;
    border-radius: 4px !important;
    transition: all 0.2s ease !important;
}
.stButton > button:hover, .stDownloadButton > button:hover {
    background: rgba(0,212,255,0.1) !important;
    box-shadow: var(--glow-cyan) !important;
}

/* ── Toggle / checkbox ── */
.stToggle label, .stCheckbox label { color: var(--text-primary) !important; }

/* ── Select box ── */
.stSelectbox > div > div {
    background: var(--bg-card) !important;
    border: 1px solid var(--border) !important;
    color: var(--text-primary) !important;
}

/* ── Alert boxes ── */
.alert-critical {
    background: rgba(255,51,85,0.12);
    border-left: 4px solid var(--accent-red);
    border-radius: 4px;
    padding: 10px 16px;
    margin: 6px 0;
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.82rem;
    color: #ffb3c0;
}
.alert-warning {
    background: rgba(255,204,0,0.10);
    border-left: 4px solid var(--accent-yellow);
    border-radius: 4px;
    padding: 10px 16px;
    margin: 6px 0;
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.82rem;
    color: #ffe680;
}
.alert-info {
    background: rgba(0,212,255,0.08);
    border-left: 4px solid var(--accent-cyan);
    border-radius: 4px;
    padding: 10px 16px;
    margin: 6px 0;
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.82rem;
    color: #99eaff;
}

/* ── Status badges ── */
.badge-online, .badge-live {
    display: inline-block;
    background: rgba(0,255,136,0.15);
    border: 1px solid var(--accent-green);
    color: var(--accent-green);
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.7rem;
    padding: 2px 10px;
    border-radius: 20px;
    letter-spacing: 2px;
    animation: pulse-green 2s infinite;
}
.badge-attack {
    display: inline-block;
    background: rgba(255,51,85,0.2);
    border: 1px solid var(--accent-red);
    color: var(--accent-red);
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.7rem;
    padding: 2px 10px;
    border-radius: 20px;
    letter-spacing: 2px;
    animation: pulse-red 1s infinite;
}
.badge-sim, .badge-calibrating {
    display: inline-block;
    background: rgba(0,212,255,0.12);
    border: 1px solid var(--accent-cyan);
    color: var(--accent-cyan);
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.7rem;
    padding: 2px 10px;
    border-radius: 20px;
    letter-spacing: 1.5px;
    margin-left: 6px;
}
@keyframes pulse-green {
    0%,100% { box-shadow: 0 0 4px rgba(0,255,136,0.3); }
    50%      { box-shadow: 0 0 12px rgba(0,255,136,0.7); }
}
@keyframes pulse-red {
    0%,100% { box-shadow: 0 0 4px rgba(255,51,85,0.4); }
    50%      { box-shadow: 0 0 16px rgba(255,51,85,0.9); }
}

/* ── Section header bar ── */
.section-header {
    background: linear-gradient(90deg, rgba(0,212,255,0.1) 0%, transparent 100%);
    border-left: 3px solid var(--accent-cyan);
    padding: 8px 16px;
    margin-bottom: 18px;
    font-family: 'Rajdhani', sans-serif;
    font-size: 1.3rem;
    font-weight: 700;
    letter-spacing: 3px;
    color: var(--accent-cyan);
}

/* ── Repeat chip inside alert boxes ── */
.repeat-chip {
    display: inline-block;
    background: rgba(255,255,255,0.12);
    border: 1px solid rgba(255,255,255,0.22);
    border-radius: 10px;
    padding: 0 7px;
    margin-left: 8px;
    font-size: 0.72rem;
    color: #e2eaf5;
}

/* ── Mono text ── */
.mono { font-family: 'Share Tech Mono', monospace; }

/* ── Progress bar override ── */
.stProgress > div > div > div {
    background: linear-gradient(90deg, var(--accent-cyan), var(--accent-green)) !important;
}

/* ── Divider ── */
hr { border-color: var(--border) !important; }
</style>
"""

# ─── Page Configuration ──────────────────────────────────────────────────────
st.set_page_config(
    page_title="KIDS — Host & Kernel Intrusion Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(DARK_THEME_CSS, unsafe_allow_html=True)

# ─── Cached Shared Resources ─────────────────────────────────────────────────
@st.cache_resource
def get_rules_config() -> dict[str, Any]:
    return load_rules_config()


@st.cache_resource
def get_storage() -> AlertStorage:
    return AlertStorage()


CONFIG = get_rules_config()
STORAGE = get_storage()
REFRESH_SECONDS = int(CONFIG["general"].get("refresh_interval_seconds", 3))
HISTORY_MAXLEN = int(CONFIG["general"].get("history_maxlen", 60))
WINDOW_SECONDS = REFRESH_SECONDS * HISTORY_MAXLEN
THRESHOLDS = CONFIG["thresholds"]
SAMPLE_REPLAY_PATH = PROJECT_ROOT / "models" / "sample_replay.csv"
EVAL_REPORT_PATH = PROJECT_ROOT / CONFIG["ml"]["eval_report_path"]

DATA_MODES = ["Live Host (psutil)", "Simulated / Demo", "CSV Replay"]
NAV_PAGES = [
    "🏠  Home",
    "📡  Real-Time Monitoring",
    "🚨  Alerts & Logs",
    "📊  System Metrics",
    "🧪  Model Performance",
    "ℹ️  About Project",
]


# ─── Session State Initialization ────────────────────────────────────────────
def init_session_state() -> None:
    if "detector" not in st.session_state:
        st.session_state.detector = DetectionEngine(CONFIG)
    if "live_collector" not in st.session_state:
        st.session_state.live_collector = LiveHostCollector(top_processes=10)
    if "sim_collector" not in st.session_state:
        st.session_state.sim_collector = SimulationCollector(top_processes=8)
    if "replay_collector" not in st.session_state:
        st.session_state.replay_collector = None
    if "replay_source_name" not in st.session_state:
        st.session_state.replay_source_name = ""
    if "data_mode" not in st.session_state:
        st.session_state.data_mode = "Live Host (psutil)"
    if "attack_mode" not in st.session_state:
        st.session_state.attack_mode = False
    if "tick" not in st.session_state:
        st.session_state.tick = 0
    if "last_metrics" not in st.session_state:
        st.session_state.last_metrics = None
    if "last_new_alerts" not in st.session_state:
        st.session_state.last_new_alerts = []
    if "last_suppressed_count" not in st.session_state:
        st.session_state.last_suppressed_count = 0
    if "history_rows" not in st.session_state:
        st.session_state.history_rows = []


init_session_state()


# ─── Telemetry Tick Processing ───────────────────────────────────────────────
def _get_active_collector(data_mode: str):
    if data_mode == "Live Host (psutil)":
        return st.session_state.live_collector
    if data_mode == "CSV Replay":
        if st.session_state.replay_collector is not None:
            return st.session_state.replay_collector
        if SAMPLE_REPLAY_PATH.exists():
            st.session_state.replay_collector = CSVReplayCollector.from_path(SAMPLE_REPLAY_PATH)
            st.session_state.replay_source_name = SAMPLE_REPLAY_PATH.name
            return st.session_state.replay_collector
    return st.session_state.sim_collector


def run_telemetry_tick() -> tuple[dict[str, Any], list[dict[str, Any]], int]:
    """Collect one sample, detect anomalies, apply cooldown dedup, and persist to SQLite."""
    data_mode = st.session_state.data_mode
    collector = _get_active_collector(data_mode)
    metrics = collector.collect(
        attack_mode=st.session_state.attack_mode,
        tick=st.session_state.tick,
    )
    st.session_state.tick += 1

    detector: DetectionEngine = st.session_state.detector
    raw_alerts = detector.detect(metrics)
    emitted: list[dict[str, Any]] = []
    suppressed = 0

    for alert in raw_alerts:
        dedup_key = alert["dedup_key"]
        # Always emit INFO alerts once per key inside cooldown
        should_emit, existing_id = detector.deduplicator.check(dedup_key)
        if should_emit:
            alert_id = STORAGE.insert_alert(alert)
            detector.deduplicator.register(dedup_key, alert_id)
            alert["id"] = alert_id
            alert["repeat_count"] = 1
            emitted.append(alert)
        else:
            suppressed += 1
            if existing_id is not None:
                STORAGE.increment_repeat(existing_id, alert["time"], alert["value"])

    STORAGE.insert_snapshot(metrics)

    st.session_state.history_rows.append({
        "Time": metrics["timestamp"].strftime("%H:%M:%S"),
        "CPU %": metrics["cpu"],
        "Mem %": metrics["memory"],
        "Net RX": metrics["net_rx"],
        "Net TX": metrics["net_tx"],
        "Disk %": metrics["disk"],
    })
    if len(st.session_state.history_rows) > HISTORY_MAXLEN:
        st.session_state.history_rows = st.session_state.history_rows[-HISTORY_MAXLEN:]

    st.session_state.last_metrics = metrics
    st.session_state.last_new_alerts = emitted
    st.session_state.last_suppressed_count = suppressed
    return metrics, emitted, suppressed


def ensure_initial_tick() -> tuple[dict[str, Any], list[dict[str, Any]], int]:
    if st.session_state.last_metrics is None:
        return run_telemetry_tick()
    return (
        st.session_state.last_metrics,
        st.session_state.last_new_alerts,
        st.session_state.last_suppressed_count,
    )


def history_to_df() -> pd.DataFrame:
    rows = st.session_state.history_rows
    return pd.DataFrame(rows) if rows else pd.DataFrame()


def status_emoji(value: float, limits: dict[str, Any]) -> str:
    state = DetectionEngine.metric_status(value, limits)
    if state == "CRITICAL":
        return "🔴"
    if state == "WARNING":
        return "🟡"
    return "🟢"


def alert_css_class(level: str) -> str:
    if level == "CRITICAL":
        return "alert-critical"
    if level == "INFO":
        return "alert-info"
    return "alert-warning"


def render_alert_card(alert: dict[str, Any]) -> str:
    cls = alert_css_class(alert["level"])
    ts = html.escape(str(alert.get("time", "")))
    lvl = html.escape(str(alert.get("level", "")))
    rule = html.escape(str(alert.get("rule", "")).upper())
    msg = html.escape(str(alert.get("message", "")))
    repeat_cnt = int(alert.get("repeat_count", 1))
    repeat_html = f'<span class="repeat-chip">&times;{repeat_cnt}</span>' if repeat_cnt > 1 else ""
    sim_html = '<span class="repeat-chip">SIM</span>' if alert.get("simulated") else ""
    return (
        f'<div class="{cls}">'
        f'<span style="opacity:0.65">[{ts}]</span>  '
        f'<b>[{lvl}]</b>  '
        f'<span style="opacity:0.75">[{rule}]</span>  '
        f'{msg}{sim_html}{repeat_html}'
        f'</div>'
    )


def load_eval_report() -> dict[str, Any] | None:
    if not EVAL_REPORT_PATH.exists():
        return None
    try:
        return json.loads(EVAL_REPORT_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _calibration_badge(metrics: dict[str, Any]) -> str:
    if metrics.get("source_mode") != "Live Host (psutil)":
        return ""
    det: DetectionEngine = st.session_state.detector
    if det.is_live_calibrated:
        return '<span class="badge-sim">ML BASELINE READY</span>'
    done, total = det.calibration_progress
    return f'<span class="badge-calibrating">CALIBRATING {done}/{total}</span>'


def _mode_badges(metrics: dict[str, Any]) -> str:
    src = metrics.get("source_mode", "Unknown")
    if st.session_state.attack_mode:
        primary = '<span class="badge-attack">⚠ ATTACK SIM ACTIVE</span>'
    elif src == "Live Host (psutil)":
        primary = '<span class="badge-live">● LIVE HOST</span>'
    elif src == "CSV Replay":
        primary = '<span class="badge-live">● CSV REPLAY</span>'
    else:
        primary = '<span class="badge-online">● NORMAL (SIM)</span>'
    return primary + _calibration_badge(metrics)


# ─── Sidebar ──────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("""
    <div style='text-align:center; padding:16px 0 8px'>
        <div style='font-family:Rajdhani,sans-serif; font-size:1.8rem; font-weight:700;
                    letter-spacing:4px; color:#00d4ff;'>
            🛡️ KIDS
        </div>
        <div style='font-family:Share Tech Mono,monospace; font-size:0.65rem;
                    color:#7a9ab8; letter-spacing:2px; margin-top:4px;'>
            HOST &amp; KERNEL INTRUSION DETECTION
        </div>
    </div>
    <hr style='border-color:#1a3050; margin:8px 0 16px;'>
    """, unsafe_allow_html=True)

    page = st.selectbox(
        "NAVIGATION",
        NAV_PAGES,
        label_visibility="collapsed",
    )

    st.markdown("<hr style='border-color:#1a3050; margin:16px 0;'>", unsafe_allow_html=True)

    # ── Data source selector ──
    selected_mode = st.selectbox(
        "Telemetry Source",
        DATA_MODES,
        index=DATA_MODES.index(st.session_state.data_mode),
    )
    if selected_mode != st.session_state.data_mode:
        st.session_state.data_mode = selected_mode
        st.session_state.history_rows = []
        st.session_state.detector.reset_state()
        STORAGE.insert_alert({
            "time": datetime.now(UTC).astimezone().strftime("%Y-%m-%d %H:%M:%S"),
            "level": "INFO",
            "metric": "SOURCE",
            "value": 0.0,
            "message": f"Telemetry source switched to '{selected_mode}'.",
            "rule": "system-info",
            "source_mode": selected_mode,
            "dedup_key": f"system:mode:{selected_mode}",
            "simulated": False,
        })
        run_telemetry_tick()

    if st.session_state.data_mode == "CSV Replay":
        uploaded = st.file_uploader("Upload Replay CSV (optional)", type=["csv"])
        if uploaded is not None:
            try:
                replay_df = pd.read_csv(uploaded)
                st.session_state.replay_collector = CSVReplayCollector(replay_df)
                st.session_state.replay_source_name = uploaded.name
                st.caption(f"Loaded {uploaded.name} ({len(replay_df)} rows)")
            except (OSError, ValueError, KeyError, pd.errors.ParserError, pd.errors.EmptyDataError) as exc:
                st.error(f"Invalid CSV: {exc}")
        elif SAMPLE_REPLAY_PATH.exists():
            st.caption(f"Using built-in `{SAMPLE_REPLAY_PATH.name}`")
        else:
            st.warning("No replay CSV found — run `python3 train_model.py` or upload one.")

    # ── Attack Simulation toggle (preserved across all modes) ──
    attack_mode = st.toggle(
        "⚡ Attack Simulation Mode",
        value=st.session_state.attack_mode,
        help="Overlays synthetic intrusion spikes and suspicious processes for safe demos.",
    )
    st.session_state.attack_mode = attack_mode

    if attack_mode:
        st.markdown('<div class="badge-attack">⚠ ATTACK ACTIVE</div>', unsafe_allow_html=True)
    else:
        badge_cls = "badge-live" if st.session_state.data_mode != "Simulated / Demo" else "badge-online"
        label = "● LIVE NORMAL" if st.session_state.data_mode == "Live Host (psutil)" else "● NORMAL"
        st.markdown(f'<div class="{badge_cls}">{label}</div>', unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    # ── Refresh controls ──
    auto_refresh = st.toggle(f"Auto Refresh ({REFRESH_SECONDS}s)", value=True)
    col_r1, col_r2 = st.columns(2)
    if col_r1.button("🔄 Refresh"):
        run_telemetry_tick()
        st.rerun()
    if st.session_state.data_mode == "Live Host (psutil)" and col_r2.button("🎯 Recalibrate"):
        st.session_state.detector.reset_live_calibration()
        st.toast("Live host ML baseline reset — recalibrating.")
        st.rerun()

    st.markdown("<hr style='border-color:#1a3050; margin:16px 0;'>", unsafe_allow_html=True)

    # ── Persistent DB stats ──
    st.markdown("""
    <div style='font-family:Rajdhani,sans-serif; font-size:0.75rem;
                letter-spacing:2px; color:#7a9ab8; margin-bottom:10px;'>
        STORED ALERTS (SQLITE)
    </div>
    """, unsafe_allow_html=True)
    counts = STORAGE.get_alert_counts()
    col_a, col_b = st.columns(2)
    col_a.metric("Alerts", counts["TOTAL"])
    col_b.metric("Critical", counts["CRITICAL"])

    st.markdown("<br>", unsafe_allow_html=True)
    if st.button("🗑️  Clear Alert DB"):
        STORAGE.clear_alerts()
        st.session_state.detector.deduplicator.reset()
        st.session_state.last_new_alerts = []
        st.rerun()


# ─── Page Renderers ──────────────────────────────────────────────────────────
def render_home(metrics: dict[str, Any]) -> None:
    st.markdown("""
    <div style='padding:26px 0 20px; text-align:center;'>
        <div style='font-family:Rajdhani,sans-serif; font-size:3rem; font-weight:700;
                    letter-spacing:6px; color:#00d4ff; text-shadow: 0 0 30px rgba(0,212,255,0.5);'>
            KIDS
        </div>
        <div style='font-family:Share Tech Mono,monospace; font-size:0.9rem;
                    color:#7a9ab8; letter-spacing:3px; margin-top:8px;'>
            HOST &amp; KERNEL-LEVEL INTRUSION DETECTION SYSTEM
        </div>
    </div>
    """, unsafe_allow_html=True)

    if st.session_state.attack_mode:
        st.markdown("""
        <div style='background:rgba(255,51,85,0.15); border:1px solid #ff3355;
                    border-radius:6px; padding:14px 20px; text-align:center;
                    font-family:Share Tech Mono,monospace; color:#ff3355;
                    font-size:0.9rem; letter-spacing:2px; animation:pulse-red 1s infinite;'>
            ⚠  ATTACK SIMULATION MODE ACTIVE — SYNTHETIC INTRUSION OVERLAY ENABLED  ⚠
        </div>
        """, unsafe_allow_html=True)
    else:
        src = html.escape(metrics["source_mode"].upper())
        st.markdown(f"""
        <div style='background:rgba(0,255,136,0.08); border:1px solid #00ff88;
                    border-radius:6px; padding:14px 20px; text-align:center;
                    font-family:Share Tech Mono,monospace; color:#00ff88;
                    font-size:0.9rem; letter-spacing:2px;'>
            ● SYSTEM NORMAL — MONITORING VIA {src}
        </div>
        """, unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    c1, c2, c3, c4, c5 = st.columns(5)
    cpu_delta = None
    if len(st.session_state.history_rows) >= 2:
        prev_cpu = st.session_state.history_rows[-2]["CPU %"]
        cpu_delta = f"{metrics['cpu'] - prev_cpu:+.1f}%"
    c1.metric("CPU Usage", f"{metrics['cpu']:.1f}%", cpu_delta)
    c2.metric("Memory", f"{metrics['memory']:.1f}%")
    c3.metric("Net RX (KB/s)", f"{metrics['net_rx']:.1f}")
    c4.metric("Disk Usage", f"{metrics['disk']:.1f}%")
    c5.metric("Processes", metrics["proc_count"])

    if metrics.get("source_mode") == "Live Host (psutil)":
        st.caption(
            f"Collector self-overhead: {metrics['overhead_cpu_%']:.1f}% CPU · "
            f"{metrics['overhead_mem_mb']:.1f} MB RSS · Uptime: {metrics['uptime']}"
        )

    st.markdown("<br>", unsafe_allow_html=True)

    col1, col2, col3 = st.columns(3)
    with col1:
        st.markdown("""
        <div style='background:#0f1c2d; border:1px solid #1a3050; border-radius:8px; padding:20px;'>
            <div style='font-family:Rajdhani,sans-serif; font-size:1.1rem; font-weight:700;
                        color:#00d4ff; letter-spacing:2px; margin-bottom:10px;'>
                🔍 WHAT IS KIDS?
            </div>
            <div style='font-family:Exo 2,sans-serif; font-size:0.85rem; color:#9db8d4; line-height:1.7;'>
                KIDS monitors real host telemetry via <b>psutil</b> (with Simulated &amp; CSV Replay
                modes for repeatable demos), inspecting resource deltas, command lines, and
                process lineage to detect intrusions and anomalous behavior in real time.
            </div>
        </div>
        """, unsafe_allow_html=True)
    with col2:
        st.markdown("""
        <div style='background:#0f1c2d; border:1px solid #1a3050; border-radius:8px; padding:20px;'>
            <div style='font-family:Rajdhani,sans-serif; font-size:1.1rem; font-weight:700;
                        color:#00ff88; letter-spacing:2px; margin-bottom:10px;'>
                ⚙️ DETECTION LAYERS
            </div>
            <ul style='font-family:Exo 2,sans-serif; font-size:0.85rem; color:#9db8d4;
                       line-height:1.8; padding-left:18px; margin:0;'>
                <li>YAML rule thresholds (single source)</li>
                <li>Rolling z-score spike detection</li>
                <li>Process, cmdline regex &amp; lineage rules</li>
                <li>Isolation Forest (benchmark + live baseline)</li>
                <li>Cooldown alert deduplication</li>
            </ul>
        </div>
        """, unsafe_allow_html=True)
    with col3:
        st.markdown("""
        <div style='background:#0f1c2d; border:1px solid #1a3050; border-radius:8px; padding:20px;'>
            <div style='font-family:Rajdhani,sans-serif; font-size:1.1rem; font-weight:700;
                        color:#ffcc00; letter-spacing:2px; margin-bottom:10px;'>
                📋 TECH STACK
            </div>
            <ul style='font-family:Share Tech Mono,monospace; font-size:0.78rem; color:#9db8d4;
                       line-height:1.9; padding-left:18px; margin:0;'>
                <li>Python 3.12 + Streamlit 1.x</li>
                <li>psutil + PyYAML</li>
                <li>scikit-learn + joblib</li>
                <li>SQLite + Pandas + NumPy</li>
                <li>Altair / Streamlit Charts</li>
            </ul>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)
    st.markdown('<div class="section-header">SYSTEM ARCHITECTURE</div>', unsafe_allow_html=True)
    st.markdown("""
    <div style='background:#0a1526; border:1px solid #1a3050; border-radius:8px; padding:20px;
                font-family:Share Tech Mono,monospace; font-size:0.78rem; color:#7a9ab8; line-height:2.1;'>
    <span style='color:#00d4ff;'>[ COLLECTORS ]</span>  →  Live psutil · Simulated · CSV Replay  →  <span style='color:#00ff88;'>[ NORMALIZER ]</span><br>
    <span style='color:#00ff88;'>[ NORMALIZER ]</span>  →  Clamped % · I/O Deltas · Parent Lookup  →  <span style='color:#ffcc00;'>[ DETECTION ENGINE ]</span><br>
    <span style='color:#ffcc00;'>[ DETECTION ENGINE ]</span>  →  rules.yaml · Z-Score · Cmdline/Lineage · IsoForest  →  <span style='color:#ff6a00;'>[ DEDUPLICATOR ]</span><br>
    <span style='color:#ff6a00;'>[ DEDUPLICATOR ]</span>  →  60s Cooldown &amp; Repeat Counter  →  <span style='color:#ff3355;'>[ SQLITE + DASHBOARD UI ]</span>
    </div>
    """, unsafe_allow_html=True)


def render_realtime(
    metrics: dict[str, Any],
    new_alerts: list[dict[str, Any]],
    suppressed: int,
) -> None:
    st.markdown('<div class="section-header">REAL-TIME HOST &amp; KERNEL MONITOR</div>', unsafe_allow_html=True)

    mode_col, ts_col = st.columns([2, 3])
    with mode_col:
        st.markdown(_mode_badges(metrics), unsafe_allow_html=True)
    with ts_col:
        extra = ""
        if metrics.get("source_mode") == "CSV Replay":
            extra = f" | ROW {metrics.get('replay_row', 0)}/{metrics.get('replay_total', 0)}"
        st.markdown(
            f'<span class="mono" style="color:#7a9ab8; font-size:0.8rem;">'
            f'LAST UPDATE: {metrics["timestamp"].strftime("%Y-%m-%d %H:%M:%S")}'
            f' | UPTIME: {metrics["uptime"]}{extra}</span>',
            unsafe_allow_html=True,
        )

    st.markdown("<br>", unsafe_allow_html=True)

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric(f"{status_emoji(metrics['cpu'], THRESHOLDS['cpu'])} CPU", f"{metrics['cpu']:.1f}%")
    c2.metric(f"{status_emoji(metrics['memory'], THRESHOLDS['memory'])} MEM", f"{metrics['memory']:.1f}%")
    c3.metric(f"{status_emoji(metrics['net_rx'], THRESHOLDS['net_rx'])} NET RX", f"{metrics['net_rx']:.1f} KB/s")
    c4.metric(f"{status_emoji(metrics['net_tx'], THRESHOLDS['net_tx'])} NET TX", f"{metrics['net_tx']:.1f} KB/s")
    c5.metric(f"{status_emoji(metrics['disk'], THRESHOLDS['disk'])} DISK", f"{metrics['disk']:.1f}%")

    if metrics.get("disk_io_available") and metrics.get("disk_read_mb_s") is not None:
        st.caption(
            f"Disk Throughput — Read: {metrics['disk_read_mb_s']:.2f} MB/s · "
            f"Write: {metrics['disk_write_mb_s']:.2f} MB/s"
        )
    elif metrics.get("source_mode") == "Live Host (psutil)":
        st.caption("Disk I/O throughput counters unavailable on this host/sandbox; showing root disk usage %.")

    st.markdown("<br>", unsafe_allow_html=True)

    df = history_to_df()
    if not df.empty:
        df_indexed = df.set_index("Time")
        st.markdown(f"**CPU & Memory Usage ({len(df)} samples · up to ~{WINDOW_SECONDS}s window)**")
        st.line_chart(df_indexed[["CPU %", "Mem %"]], height=200, width="stretch")

        col_l, col_r = st.columns(2)
        with col_l:
            st.markdown("**Network RX / TX (KB/s)**")
            st.line_chart(df_indexed[["Net RX", "Net TX"]], height=190, width="stretch")
        with col_r:
            st.markdown("**Disk Usage (%)**")
            st.line_chart(df_indexed[["Disk %"]], height=190, width="stretch")

    st.markdown("<br>", unsafe_allow_html=True)
    st.markdown('<div class="section-header">PROCESS MONITOR</div>', unsafe_allow_html=True)
    proc_df = pd.DataFrame(metrics["processes"])
    if not proc_df.empty:
        cols_order = [
            c for c in ["process", "pid", "parent", "user", "cpu_%", "mem_%", "status", "cmdline"]
            if c in proc_df.columns
        ]
        st.dataframe(
            proc_df[cols_order],
            width="stretch",
            hide_index=True,
            column_config={
                "cpu_%": st.column_config.ProgressColumn("CPU %", min_value=0, max_value=100),
                "mem_%": st.column_config.ProgressColumn("MEM %", min_value=0, max_value=100),
            },
        )
        st.markdown("**Top Process CPU Usage**")
        proc_chart = pd.DataFrame({
            "Process": [f"{p['process']} ({p['pid']})" for p in metrics["processes"]],
            "CPU %": [p["cpu_%"] for p in metrics["processes"]],
        }).set_index("Process")
        st.bar_chart(proc_chart, height=200, width="stretch")

    # Latest tick alerts + cooldown summary
    st.markdown("<br>", unsafe_allow_html=True)
    st.markdown('<div class="section-header">ANOMALIES DETECTED THIS TICK</div>', unsafe_allow_html=True)
    if new_alerts:
        for alert in new_alerts:
            st.markdown(render_alert_card(alert), unsafe_allow_html=True)
    elif suppressed > 0:
        st.markdown(
            f'<div class="alert-info">{suppressed} duplicate alert(s) suppressed by cooldown '
            f'({CONFIG["general"]["alert_cooldown_seconds"]}s window); repeat counts updated in SQLite.</div>',
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            '<div class="alert-info">No anomalies detected on this tick.</div>',
            unsafe_allow_html=True,
        )


def render_alerts() -> None:
    st.markdown('<div class="section-header">ALERTS &amp; INTRUSION LOG (SQLITE)</div>', unsafe_allow_html=True)

    counts = STORAGE.get_alert_counts()
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Stored", counts["TOTAL"])
    c2.metric("Critical", counts["CRITICAL"])
    c3.metric("Warnings", counts["WARNING"])
    c4.metric("Info Events", counts["INFO"])

    st.markdown("<br>", unsafe_allow_html=True)

    fc1, fc2, fc3, fc4 = st.columns(4)
    with fc1:
        level_filter = st.selectbox("Level", ["ALL", "CRITICAL", "WARNING", "INFO"])
    with fc2:
        rule_filter = st.selectbox(
            "Rule",
            [
                "ALL",
                "threshold",
                "zscore-spike",
                "process-watch",
                "cmdline-pattern",
                "process-lineage",
                "ml-isolation-forest",
                "system-info",
            ],
        )
    with fc3:
        window_choice = st.selectbox("Time Window", ["All Time", "Last 15 min", "Last 1 hour", "Last 24 hours"])
    with fc4:
        pid_text = st.text_input("Filter PID (optional)", value="", placeholder="e.g. 1234")

    search_text = st.text_input("Search message / metric / source", value="", placeholder="e.g. nmap, CPU, reverse shell")

    since_str: str | None = None
    now = datetime.now(UTC).astimezone()
    if window_choice == "Last 15 min":
        since_str = (now - timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M:%S")
    elif window_choice == "Last 1 hour":
        since_str = (now - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
    elif window_choice == "Last 24 hours":
        since_str = (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")

    pid_filter: int | None = None
    if pid_text.strip():
        if pid_text.strip().isdigit():
            pid_filter = int(pid_text.strip())
        else:
            st.warning("PID filter must be a numeric process ID.")

    filtered = STORAGE.query_alerts(
        level=level_filter,
        rule=rule_filter,
        search=search_text,
        pid=pid_filter,
        since=since_str,
        limit=100,
    )

    if not filtered:
        st.markdown(
            '<div class="alert-info">No stored alerts match the current filters.</div>',
            unsafe_allow_html=True,
        )
    else:
        st.caption(f"Showing up to 100 most recent matching alerts ({len(filtered)} displayed).")
        for alert in filtered:
            st.markdown(render_alert_card(alert), unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)
    export_df = STORAGE.export_alerts_df(
        level=level_filter,
        rule=rule_filter,
        search=search_text,
        pid=pid_filter,
        since=since_str,
    )
    if not export_df.empty:
        csv_bytes = export_df.to_csv(index=False).encode("utf-8")
        st.download_button(
            label=f"⬇  Download Full Filtered Log as CSV ({len(export_df)} rows)",
            data=csv_bytes,
            file_name=f"kids_alert_log_{datetime.now(UTC).astimezone().strftime('%Y%m%d_%H%M%S')}.csv",
            mime="text/csv",
        )


def render_system_metrics(metrics: dict[str, Any]) -> None:
    st.markdown('<div class="section-header">SYSTEM METRICS DASHBOARD</div>', unsafe_allow_html=True)

    st.markdown("#### Current Snapshot")
    snap_rows = []
    for key, limits in THRESHOLDS.items():
        val = float(metrics.get(key, 0.0))
        unit = limits.get("unit", "")
        state = DetectionEngine.metric_status(val, limits)
        icon = {"CRITICAL": "🔴 CRITICAL", "WARNING": "🟡 WARNING", "OK": "🟢 OK"}[state]
        snap_rows.append({
            "Metric": limits.get("label", key.upper()),
            "Value": f"{val:.1f} {unit}",
            "Status": icon,
        })
    snap_rows.append({
        "Metric": "Processes",
        "Value": str(metrics["proc_count"]),
        "Status": "🟢 OK",
    })
    st.dataframe(pd.DataFrame(snap_rows), width="stretch", hide_index=True)

    st.markdown("<br>", unsafe_allow_html=True)
    df = history_to_df()
    if not df.empty:
        df_indexed = df.set_index("Time")
        st.markdown(f"#### All Metrics Trend ({len(df)} samples · up to ~{WINDOW_SECONDS}s window)")
        st.line_chart(df_indexed[["CPU %", "Mem %", "Disk %"]], height=250, width="stretch")

        st.markdown("<br>", unsafe_allow_html=True)
        col1, col2 = st.columns(2)
        with col1:
            st.markdown("#### Summary Statistics")
            summary = df[["CPU %", "Mem %", "Net RX", "Net TX", "Disk %"]].describe().round(2)
            st.dataframe(summary, width="stretch")
        with col2:
            st.markdown("#### Alert Distribution (SQLite)")
            counts = STORAGE.get_alert_counts()
            if counts["TOTAL"] > 0:
                dist = pd.DataFrame({
                    "Level": ["CRITICAL", "WARNING", "INFO"],
                    "Count": [counts["CRITICAL"], counts["WARNING"], counts["INFO"]],
                }).set_index("Level")
                st.bar_chart(dist, height=220, width="stretch")
            else:
                st.info("No alerts stored yet.")

    st.markdown("<br>", unsafe_allow_html=True)
    st.markdown('<div class="section-header">DETECTION THRESHOLDS (rules.yaml)</div>', unsafe_allow_html=True)
    thr_rows = []
    for key, limits in THRESHOLDS.items():
        unit = limits.get("unit", "")
        thr_rows.append({
            "Metric": limits.get("label", key.upper()),
            "Warning Level": f"{limits['warning']:g} {unit}",
            "Critical Level": f"{limits['critical']:g} {unit}",
            "Current Value": f"{metrics.get(key, 0.0):.2f} {unit}",
        })
    st.dataframe(pd.DataFrame(thr_rows), width="stretch", hide_index=True)


def render_model_performance() -> None:
    st.markdown('<div class="section-header">MODEL PERFORMANCE &amp; EVALUATION</div>', unsafe_allow_html=True)

    report = load_eval_report()
    if report is None:
        st.warning("No evaluation report found. Run `python3 train_model.py` to generate model artifacts.")
        return

    src_type = report.get("source_type", "unknown")
    badge_note = (
        "EXTERNAL CSV DATASET" if src_type == "external-csv" else "SYNTHETIC BENCHMARK (REPRODUCIBLE)"
    )
    alert_cls = "alert-info" if src_type == "external-csv" else "alert-warning"
    st.markdown(
        f'<div class="{alert_cls}">'
        f'<b>[{badge_note}]</b>  Dataset: {html.escape(str(report.get("dataset_name", "")))} · '
        f'Run at {html.escape(str(report.get("created_at", "")))} · '
        f'Split: {html.escape(str(report["split"]["strategy"]))}'
        f'</div>',
        unsafe_allow_html=True,
    )
    if src_type != "external-csv":
        st.caption(
            "Tip: Evaluate on a real dataset (e.g., BETH / NSL-KDD / UNSW-NB15 mapped to "
            "`cpu,memory,net_rx,net_tx,disk,label`) with `python3 train_model.py --dataset path/to/data.csv`."
        )

    st.markdown("<br>", unsafe_allow_html=True)
    split = report["split"]
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Train Rows", split["train_rows"])
    c2.metric("Val Rows", split["val_rows"])
    c3.metric("Test Rows", split["test_rows"])
    c4.metric("Test Attack Rate", f"{split['test_attack_rate'] * 100:.1f}%")

    st.markdown("<br>", unsafe_allow_html=True)
    st.markdown("#### Model Comparison (Held-Out Test Split)")
    rows = []
    for name, m in report["models"].items():
        rows.append({
            "Detector": name,
            "Precision": m["precision"],
            "Recall": m["recall"],
            "F1 Score": m["f1"],
            "FPR": m["fpr"],
            "ROC-AUC": m["roc_auc"],
            "PR-AUC": m["pr_auc"],
        })
    comp_df = pd.DataFrame(rows)
    st.dataframe(comp_df, width="stretch", hide_index=True)

    col_l, col_r = st.columns(2)
    with col_l:
        st.markdown("#### ROC Curves")
        roc_records = []
        for label, pts in report.get("roc_curves", {}).items():
            for pt in pts:
                roc_records.append({"Model": label, "FPR": pt["fpr"], "TPR": pt["tpr"]})
        if roc_records:
            roc_df = pd.DataFrame(roc_records)
            chart = (
                alt.Chart(roc_df)
                .mark_line(strokeWidth=2)
                .encode(
                    x=alt.X("FPR:Q", title="False Positive Rate", scale=alt.Scale(domain=[0, 1])),
                    y=alt.Y("TPR:Q", title="True Positive Rate", scale=alt.Scale(domain=[0, 1])),
                    color=alt.Color("Model:N"),
                    tooltip=["Model", "FPR", "TPR"],
                )
                .properties(height=280)
                .configure_view(strokeOpacity=0)
            )
            st.altair_chart(chart, width="stretch")

    with col_r:
        st.markdown("#### Confusion Matrices (Test Set)")
        cm_rows = []
        for name, m in report["models"].items():
            cm = m["confusion_matrix"]
            cm_rows.append({
                "Detector": name,
                "TN": cm["tn"],
                "FP": cm["fp"],
                "FN": cm["fn"],
                "TP": cm["tp"],
            })
        st.dataframe(pd.DataFrame(cm_rows), width="stretch", hide_index=True)

        st.markdown("#### Dataset Scenario Breakdown")
        scen_df = pd.DataFrame(
            list(report.get("scenario_counts", {}).items()),
            columns=["Scenario", "Samples"],
        ).set_index("Scenario")
        st.bar_chart(scen_df, height=180, width="stretch")


def render_about() -> None:
    st.markdown('<div class="section-header">ABOUT THIS PROJECT</div>', unsafe_allow_html=True)

    st.markdown("""
    <div style='background:#0f1c2d; border:1px solid #1a3050; border-radius:8px;
                padding:28px; font-family:Exo 2,sans-serif; color:#9db8d4; line-height:1.8;'>

    <h3 style='font-family:Rajdhani,sans-serif; color:#00d4ff; letter-spacing:3px;'>
        Project Overview
    </h3>
    <p>
        <b style='color:#e2eaf5;'>KIDS (Host &amp; Kernel-Level Intrusion Detection System)</b>
        is a real-time cybersecurity monitoring dashboard designed for OS/security coursework.
        It collects <b style='color:#00ff88;'>live host telemetry via psutil</b> and also
        retains <b style='color:#00d4ff;'>Simulated / Demo</b> and <b style='color:#00d4ff;'>CSV Replay</b>
        modes for repeatable classroom demos and attack scenario testing.
    </p>

    <h3 style='font-family:Rajdhani,sans-serif; color:#00d4ff; letter-spacing:3px; margin-top:20px;'>
        Detection Techniques
    </h3>
    <ul>
        <li><b style='color:#ffcc00;'>Externalized Thresholds (rules.yaml):</b>
            Single source of truth for CPU, Memory, Network RX/TX, and Disk warning/critical limits
            with accurate per-metric units.</li>
        <li><b style='color:#ffcc00;'>Rolling Z-Score Spike Detection:</b>
            Flags abrupt deviations from the recent host baseline even below static limits.</li>
        <li><b style='color:#ffcc00;'>Process, Command-Line &amp; Lineage Rules:</b>
            Inspects watchlisted binaries, regex patterns (reverse shells, port-scan flags, SUID changes),
            and suspicious parent→child process spawns with allowlist support.</li>
        <li><b style='color:#ffcc00;'>Isolation Forest (ML):</b>
            Uses a reproducible offline-trained benchmark model for Simulation/Replay modes and
            adapts via live baseline calibration on real host traffic.</li>
        <li><b style='color:#ffcc00;'>Cooldown Deduplication &amp; SQLite Storage:</b>
            Suppresses repeated noise for the same rule/PID within a configurable window while
            incrementing repeat counts in persistent SQLite history.</li>
    </ul>

    <h3 style='font-family:Rajdhani,sans-serif; color:#00d4ff; letter-spacing:3px; margin-top:20px;'>
        Honest Scope &amp; Limitations
    </h3>
    <p>
        True kernel-space telemetry (raw syscall interception) requires privileged Linux hooks
        such as <b>eBPF</b>, <b>auditd</b>, or loadable kernel modules. This cross-platform build
        operates in user space using <code>psutil</code> so it runs safely on macOS, Linux, and Windows
        without root privileges or kernel extensions.
    </p>

    <h3 style='font-family:Rajdhani,sans-serif; color:#00d4ff; letter-spacing:3px; margin-top:20px;'>
        Technologies Used
    </h3>
    <table style='width:100%; border-collapse:collapse; font-family:Share Tech Mono,monospace;
                  font-size:0.8rem;'>
        <tr style='border-bottom:1px solid #1a3050;'>
            <td style='padding:8px; color:#7a9ab8;'>FRONTEND</td>
            <td style='padding:8px; color:#e2eaf5;'>Streamlit 1.x + Altair</td>
        </tr>
        <tr style='border-bottom:1px solid #1a3050;'>
            <td style='padding:8px; color:#7a9ab8;'>TELEMETRY</td>
            <td style='padding:8px; color:#e2eaf5;'>psutil + CSV Replay + Synthetic Demo</td>
        </tr>
        <tr style='border-bottom:1px solid #1a3050;'>
            <td style='padding:8px; color:#7a9ab8;'>ML &amp; RULES</td>
            <td style='padding:8px; color:#e2eaf5;'>scikit-learn (IsolationForest / RandomForest), joblib, PyYAML</td>
        </tr>
        <tr style='border-bottom:1px solid #1a3050;'>
            <td style='padding:8px; color:#7a9ab8;'>PERSISTENCE</td>
            <td style='padding:8px; color:#e2eaf5;'>SQLite3 + Pandas + NumPy</td>
        </tr>
        <tr>
            <td style='padding:8px; color:#7a9ab8;'>TESTING &amp; CI</td>
            <td style='padding:8px; color:#e2eaf5;'>unittest / pytest + GitHub Actions</td>
        </tr>
    </table>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)
    st.markdown("""
    <div style='text-align:center; font-family:Share Tech Mono,monospace;
                font-size:0.75rem; color:#7a9ab8; letter-spacing:2px;'>
        KIDS v2.0.0  ·  HOST &amp; KERNEL INTRUSION DETECTION SYSTEM
    </div>
    """, unsafe_allow_html=True)


# ─── Non-blocking Live Fragment vs Static Pages ───────────────────────────────
is_live_page = ("Home" in page) or ("Real-Time" in page) or ("System Metrics" in page)

if is_live_page:
    interval = REFRESH_SECONDS if auto_refresh else None

    @st.fragment(run_every=interval)
    def live_dashboard_fragment() -> None:
        if auto_refresh or st.session_state.last_metrics is None:
            metrics, new_alerts, suppressed = run_telemetry_tick()
        else:
            metrics, new_alerts, suppressed = ensure_initial_tick()

        if "Home" in page:
            render_home(metrics)
        elif "Real-Time" in page:
            render_realtime(metrics, new_alerts, suppressed)
        elif "System Metrics" in page:
            render_system_metrics(metrics)

    live_dashboard_fragment()

elif "Alerts" in page:
    render_alerts()
elif "Model Performance" in page:
    render_model_performance()
elif "About" in page:
    render_about()
