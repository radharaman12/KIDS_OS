# 🛡️ KIDS — Host & Kernel-Level Intrusion Detection System

A real-time cybersecurity monitoring dashboard built with **Python + Streamlit + psutil + SQLite + scikit-learn**.
Monitors live host telemetry (with **Simulated / Demo** and **CSV Replay** modes preserved for repeatable demos), detects anomalies using editable YAML rules, rolling z-scores, command-line/lineage checks, and an Isolation Forest ML model, and stores deduplicated alerts persistently in SQLite.

---

## 🚀 Quick Start

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the dashboard
```bash
streamlit run app.py
```

Open `http://localhost:8501` in your browser.

### 3. Optional commands
```bash
# Re-run ML training & evaluation (built-in benchmark)
python3 train_model.py

# Train & evaluate on your own labeled CSV (cpu,memory,net_rx,net_tx,disk,label)
python3 train_model.py --dataset your_file.csv

# Safely test Live Host Mode with temporary CPU / loopback load
python3 load_test.py cpu --seconds 15 --workers 2
python3 load_test.py net --seconds 10 --payload-kb 64

# Run all unit tests
python3 -m unittest test_app.py -v
```

---

## 📂 Project Structure

```text
OS_Project/
├── app.py              # Main Streamlit dashboard (run this!)
├── monitor.py          # Collects Live (psutil), Simulated, or CSV Replay metrics
├── detector.py         # Rules loader, z-score, cmdline/lineage, ML & cooldown dedup
├── database.py         # SQLite database for alerts, snapshots & eval runs
├── train_model.py      # Offline ML training & evaluation pipeline
├── load_test.py        # Safe local CPU / network test helper
├── rules.yaml          # Editable thresholds, watchlists & detection rules
├── test_app.py         # All unit tests
├── models/             # Saved ML model, eval report & sample replay CSV
│   ├── isolation_forest.joblib
│   ├── eval_report.json
│   └── sample_replay.csv
├── requirements.txt
└── README.md
```

---

## 🏗️ Architecture

```mermaid
flowchart LR
    A["monitor.py\n(Live psutil / Sim / CSV)"] --> B["detector.py\n(rules.yaml · Z-score · Cmdline/Lineage · IsoForest)"]
    B --> C["Cooldown Deduplicator\n(60s window + repeat counter)"]
    C --> D["database.py\n(SQLite: kids.db)"]
    D --> E["app.py\n(Streamlit UI · 3s fragment refresh)"]
```

---

## 🧠 Key Features

| Feature | Description |
|---|---|
| **Live Host Mode** | Real CPU, RAM, Network RX/TX KB/s deltas, disk usage/throughput, boot uptime, and running processes via `psutil` |
| **Attack Simulation Mode** | Preserved sidebar toggle overlaying synthetic intrusion bursts and suspicious processes for safe demos |
| **CSV Replay Mode** | Replay built-in held-out trace (`models/sample_replay.csv`) or upload any compatible CSV |
| **YAML Rule Engine** | Edit thresholds, watchlist, `cmdline` regexes, parent→child lineage rules, and allowlist in `rules.yaml` |
| **Z-Score Spike Detection** | Catches sudden deviations from rolling host baseline even below static limits |
| **Hybrid ML Detection** | Saved benchmark `IsolationForest` (Sim/Replay) + adaptive live baseline calibration on real host traffic |
| **Cooldown Deduplication** | Suppresses duplicate alerts within 60s and tracks repeat counts (`×N`) |
| **SQLite Persistence** | Durable alert history in `kids.db` with level, rule, time-window, PID, search filters & full CSV export |
| **Model Performance Page** | Precision, Recall, F1, FPR, ROC curves, and confusion matrices comparing rules vs. ML |
| **Non-Blocking Refresh** | Uses `@st.fragment(run_every=3)` instead of `time.sleep(3); st.rerun()` |

---

## 📊 Detection Benchmark (Held-Out Test Split)

> Note: Default results below use the **built-in reproducible synthetic benchmark** (`n=4000`, `seed=42`, chronological 60/20/20 split, including a low-and-slow combined anomaly scenario). Pass your own real dataset (e.g., BETH / NSL-KDD / UNSW-NB15 mapped to `cpu,memory,net_rx,net_tx,disk,label`) with `python3 train_model.py --dataset your_file.csv`.

| Detector | Precision | Recall | F1 Score | FPR | ROC-AUC |
|---|---:|---:|---:|---:|---:|
| Threshold Rules (`rules.yaml`) | 1.000 | 0.738 | 0.849 | 0.000 | 1.0000 |
| Isolation Forest (default, cont.=0.05) | 0.687 | 0.988 | 0.810 | 0.050 | 0.9963 |
| Isolation Forest (val-tuned threshold) | 0.947 | 0.900 | 0.923 | 0.006 | 0.9963 |
| Random Forest (supervised reference) | 1.000 | 0.988 | 0.994 | 0.000 | 1.0000 |

---

## ⚙️ Default Detection Thresholds (`rules.yaml`)

| Metric | Warning | Critical | Unit |
|---|---:|---:|---|
| CPU Usage | ≥ 75 | ≥ 90 | `%` |
| Memory | ≥ 85 | ≥ 95 | `%` |
| Net RX | ≥ 500 | ≥ 800 | `KB/s` |
| Net TX | ≥ 400 | ≥ 700 | `KB/s` |
| Disk Usage | ≥ 85 | ≥ 95 | `%` |

---

## ⚠️ Honest Scope & Limitations

True kernel-space telemetry (intercepting raw system calls like `execve`, `openat`, `connect`) requires privileged Linux instrumentation such as **eBPF** or **auditd**. This cross-platform version runs in user space via `psutil` so it works safely on macOS, Linux, and Windows without root privileges or kernel extensions.
