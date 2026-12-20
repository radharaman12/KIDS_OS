"""Detection engine: YAML rules, z-score spikes, process/lineage watch, ML, and cooldown deduplication."""

from __future__ import annotations

import logging
import pickle
import re
import time
import warnings
from collections import deque
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import yaml
from sklearn.ensemble import IsolationForest
from sklearn.exceptions import InconsistentVersionWarning
from sklearn.preprocessing import StandardScaler

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_RULES_PATH = PROJECT_ROOT / "rules.yaml"


def load_rules_config(path: Path | str | None = None) -> dict[str, Any]:
    """Load and validate the YAML rules configuration file."""
    cfg_path = Path(path) if path else DEFAULT_RULES_PATH
    with cfg_path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise TypeError(f"Invalid rules config format in {cfg_path}")
    for section in ("general", "thresholds", "process_rules", "ml"):
        if section not in data:
            raise KeyError(f"Missing required section '{section}' in {cfg_path}")
    return data


class AlertDeduplicator:
    """Suppresses repeated alerts sharing the same dedup key within a cooldown window."""

    def __init__(self, cooldown_seconds: float = 60.0) -> None:
        self.cooldown_seconds = float(cooldown_seconds)
        # dedup_key -> (last_emitted_monotonic, alert_db_id_or_None)
        self._active: dict[str, tuple[float, int | None]] = {}

    def check(self, dedup_key: str, now_mono: float | None = None) -> tuple[bool, int | None]:
        """Return (should_emit_new, existing_alert_id_if_suppressed)."""
        now = time.monotonic() if now_mono is None else now_mono
        entry = self._active.get(dedup_key)
        if entry is not None:
            last_ts, alert_id = entry
            if (now - last_ts) < self.cooldown_seconds:
                return False, alert_id
        return True, None

    def register(self, dedup_key: str, alert_id: int | None = None, now_mono: float | None = None) -> None:
        now = time.monotonic() if now_mono is None else now_mono
        self._active[dedup_key] = (now, alert_id)

    def reset(self) -> None:
        self._active.clear()


class DetectionEngine:
    """Hybrid anomaly detector driven by rules.yaml, rolling z-score, and Isolation Forest."""

    def __init__(self, config: dict[str, Any], project_root: Path | None = None) -> None:
        self.config = config
        self.root = project_root or PROJECT_ROOT
        general = config["general"]
        self.thresholds: dict[str, dict[str, Any]] = config["thresholds"]
        self.process_rules: dict[str, Any] = config["process_rules"]
        self.ml_cfg: dict[str, Any] = config["ml"]
        self.features: list[str] = list(self.ml_cfg["features"])

        self.zscore_window = int(general.get("zscore_window", 20))
        self.zscore_threshold = float(general.get("zscore_threshold", 3.0))
        self.zscore_min_samples = int(general.get("zscore_min_samples", 8))
        self.calibration_target = int(general.get("calibration_samples", 15))

        self.deduplicator = AlertDeduplicator(general.get("alert_cooldown_seconds", 60))

        self._history: dict[str, deque[float]] = {
            k: deque(maxlen=self.zscore_window) for k in self.thresholds
        }

        # Precompile process/cmdline rules
        self._allowlist = {name.lower() for name in self.process_rules.get("allowlist", [])}
        self._watchlist = {
            item["name"].lower(): item for item in self.process_rules.get("watchlist", [])
        }
        self._cmdline_rules = [
            {
                **rule,
                "regex": re.compile(rule["pattern"], re.IGNORECASE),
            }
            for rule in self.process_rules.get("cmdline_patterns", [])
        ]
        self._lineage_rules = [
            {
                "parents": {p.lower() for p in rule["parents"]},
                "children": {c.lower() for c in rule["children"]},
                "severity": rule["severity"],
                "description": rule["description"],
            }
            for rule in self.process_rules.get("lineage_rules", [])
        ]

        # Benchmark ML bundle (saved by train_model.py)
        self._benchmark_scaler: StandardScaler | None = None
        self._benchmark_model: IsolationForest | None = None
        self._load_benchmark_model()

        # Live Host adaptive baseline calibration
        self._calibration_buffer: list[list[float]] = []
        self._live_scaler: StandardScaler | None = None
        self._live_model: IsolationForest | None = None

    def _load_benchmark_model(self) -> None:
        model_path = self.root / self.ml_cfg["model_path"]
        if model_path.exists():
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("error", InconsistentVersionWarning)
                    bundle = joblib.load(model_path)
                if isinstance(bundle, dict) and "model" in bundle and "scaler" in bundle:
                    self._benchmark_model = bundle["model"]
                    self._benchmark_scaler = bundle["scaler"]
                    return
            except (
                InconsistentVersionWarning,
                ImportError,
                IndexError,
                pickle.UnpicklingError,
                TypeError,
                ValueError,
                OSError,
                KeyError,
                AttributeError,
                EOFError,
            ) as exc:
                logger.warning("Could not load %s (%s); using deterministic fallback model.", model_path, exc)
        # Deterministic fallback when model artifact is missing or built with another sklearn version
        rng = np.random.default_rng(int(self.ml_cfg.get("random_state", 42)))
        X_fallback = np.column_stack([
            np.clip(rng.normal(35, 8, 600), 0, 100),
            np.clip(rng.normal(55, 5, 600), 0, 100),
            np.clip(rng.normal(150, 30, 600), 0, None),
            np.clip(rng.normal(80, 20, 600), 0, None),
            np.clip(rng.normal(40, 8, 600), 0, 100),
        ])
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X_fallback)
        model = IsolationForest(
            contamination=float(self.ml_cfg.get("contamination", 0.05)),
            random_state=int(self.ml_cfg.get("random_state", 42)),
        )
        model.fit(X_scaled)
        self._benchmark_scaler = scaler
        self._benchmark_model = model

    @property
    def is_live_calibrated(self) -> bool:
        return self._live_model is not None and self._live_scaler is not None

    @property
    def calibration_progress(self) -> tuple[int, int]:
        return len(self._calibration_buffer), self.calibration_target

    def reset_live_calibration(self) -> None:
        self._calibration_buffer.clear()
        self._live_model = None
        self._live_scaler = None

    def reset_state(self) -> None:
        for buf in self._history.values():
            buf.clear()
        self.deduplicator.reset()
        self.reset_live_calibration()

    @staticmethod
    def metric_status(value: float, limits: dict[str, Any]) -> str:
        """Return OK / WARNING / CRITICAL status using rules.yaml limits."""
        if value >= float(limits["critical"]):
            return "CRITICAL"
        if value >= float(limits["warning"]):
            return "WARNING"
        return "OK"

    def _make_alert(
        self,
        *,
        ts_str: str,
        level: str,
        metric: str,
        value: float,
        message: str,
        rule: str,
        source_mode: str,
        dedup_key: str,
        pid: int | None = None,
        simulated: bool = False,
    ) -> dict[str, Any]:
        return {
            "time": ts_str,
            "level": level,
            "metric": metric,
            "value": round(float(value), 4),
            "message": message,
            "rule": rule,
            "source_mode": source_mode,
            "dedup_key": dedup_key,
            "pid": pid,
            "simulated": simulated,
        }

    def _check_thresholds_and_zscore(
        self, metrics: dict[str, Any], ts_str: str, source_mode: str
    ) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        simulated = bool(metrics.get("attack_simulated", False))

        for key, limits in self.thresholds.items():
            if key not in metrics:
                continue
            val = float(metrics[key])
            unit = limits.get("unit", "")
            label = limits.get("label", key.upper())
            warn = float(limits["warning"])
            crit = float(limits["critical"])

            if val >= crit:
                alerts.append(self._make_alert(
                    ts_str=ts_str,
                    level="CRITICAL",
                    metric=key.upper(),
                    value=val,
                    message=f"{label} at {val:.1f} {unit} — critical threshold (≥ {crit:g} {unit}) exceeded!",
                    rule="threshold",
                    source_mode=source_mode,
                    dedup_key=f"threshold:{key}:CRITICAL",
                    simulated=simulated,
                ))
            elif val >= warn:
                alerts.append(self._make_alert(
                    ts_str=ts_str,
                    level="WARNING",
                    metric=key.upper(),
                    value=val,
                    message=f"{label} at {val:.1f} {unit} — warning threshold (≥ {warn:g} {unit}) reached.",
                    rule="threshold",
                    source_mode=source_mode,
                    dedup_key=f"threshold:{key}:WARNING",
                    simulated=simulated,
                ))

            # Rolling z-score spike detection (evaluated against prior window before appending)
            buf = self._history[key]
            if len(buf) >= self.zscore_min_samples and not simulated:
                arr = np.asarray(buf, dtype=float)
                mean = float(arr.mean())
                std = float(arr.std())
                min_delta = float(limits.get("min_delta_for_zscore", 10.0))
                if std > 1e-6 and (val - mean) >= min_delta:
                    z = (val - mean) / std
                    if z >= self.zscore_threshold:
                        alerts.append(self._make_alert(
                            ts_str=ts_str,
                            level="WARNING",
                            metric=key.upper(),
                            value=z,
                            message=(
                                f"Sudden spike in {label}: {val:.1f} {unit} "
                                f"(z={z:.2f} vs baseline {mean:.1f} {unit})"
                            ),
                            rule="zscore-spike",
                            source_mode=source_mode,
                            dedup_key=f"zscore:{key}",
                            simulated=simulated,
                        ))
            # Only pollute the rolling baseline with non-simulated ticks
            if not simulated:
                buf.append(val)

        return alerts

    def _check_processes(
        self, metrics: dict[str, Any], ts_str: str, source_mode: str
    ) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        for proc in metrics.get("processes", []):
            name = str(proc.get("process", "")).strip()
            name_lower = name.lower()
            if name_lower in self._allowlist:
                continue

            pid = int(proc.get("pid", 0))
            user = str(proc.get("user", "unknown"))
            cmdline = str(proc.get("cmdline", ""))
            parent = str(proc.get("parent", "unknown")).lower()
            is_sim = bool(proc.get("simulated", False) and metrics.get("attack_simulated", False))

            # 1. Command-line regex rules
            matched_cmdline = False
            for rule in self._cmdline_rules:
                if cmdline and rule["regex"].search(cmdline):
                    matched_cmdline = True
                    proc["status"] = "⚠ SUSPICIOUS"
                    alerts.append(self._make_alert(
                        ts_str=ts_str,
                        level=rule["severity"],
                        metric="CMDLINE",
                        value=float(proc.get("cpu_%", 0.0)),
                        message=(
                            f"{rule['description']} — '{name}' (PID {pid}, user={user}): "
                            f"{cmdline[:90]}"
                        ),
                        rule="cmdline-pattern",
                        source_mode=source_mode,
                        dedup_key=f"cmdline:{rule['id']}:{name_lower}:{pid}",
                        pid=pid,
                        simulated=is_sim,
                    ))

            # 2. Watchlist name check (skip if require_cmdline_match and no regex hit)
            watch_entry = self._watchlist.get(name_lower)
            if watch_entry and (not watch_entry.get("require_cmdline_match") or matched_cmdline):
                proc["status"] = "⚠ SUSPICIOUS"
                alerts.append(self._make_alert(
                    ts_str=ts_str,
                    level=watch_entry["severity"],
                    metric="PROCESS",
                    value=float(proc.get("cpu_%", 0.0)),
                    message=(
                        f"Watchlisted process '{name}' (PID {pid}, user={user}) — "
                        f"{watch_entry['description']}"
                    ),
                    rule="process-watch",
                    source_mode=source_mode,
                    dedup_key=f"watchlist:{name_lower}:{pid}",
                    pid=pid,
                    simulated=is_sim,
                ))

            # 3. Parent -> child lineage checks
            for lrule in self._lineage_rules:
                if parent in lrule["parents"] and name_lower in lrule["children"]:
                    proc["status"] = "⚠ SUSPICIOUS"
                    alerts.append(self._make_alert(
                        ts_str=ts_str,
                        level=lrule["severity"],
                        metric="LINEAGE",
                        value=float(proc.get("cpu_%", 0.0)),
                        message=(
                            f"{lrule['description']}: '{parent}' → '{name}' "
                            f"(PID {pid}, user={user})"
                        ),
                        rule="process-lineage",
                        source_mode=source_mode,
                        dedup_key=f"lineage:{parent}:{name_lower}:{pid}",
                        pid=pid,
                        simulated=is_sim,
                    ))

        return alerts

    def _check_ml(
        self, metrics: dict[str, Any], ts_str: str, source_mode: str
    ) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        vec = [float(metrics.get(f, 0.0)) for f in self.features]
        is_live = source_mode == "Live Host (psutil)"
        simulated = bool(metrics.get("attack_simulated", False))

        # Calibrate adaptive baseline on Live Host Mode before scoring
        if is_live and not self.is_live_calibrated:
            if not simulated:
                self._calibration_buffer.append(vec)
                if len(self._calibration_buffer) >= self.calibration_target:
                    X_base = np.asarray(self._calibration_buffer, dtype=float)
                    scaler = StandardScaler()
                    X_scaled = scaler.fit_transform(X_base)
                    model = IsolationForest(
                        contamination=float(self.ml_cfg.get("contamination", 0.05)),
                        random_state=int(self.ml_cfg.get("random_state", 42)),
                    )
                    model.fit(X_scaled)
                    self._live_scaler = scaler
                    self._live_model = model
                    alerts.append(self._make_alert(
                        ts_str=ts_str,
                        level="INFO",
                        metric="BASELINE",
                        value=float(len(self._calibration_buffer)),
                        message=(
                            f"Live host baseline calibrated on {len(self._calibration_buffer)} samples. "
                            "Adaptive Isolation Forest is now active."
                        ),
                        rule="system-info",
                        source_mode=source_mode,
                        dedup_key="system:live-calibrated",
                        simulated=False,
                    ))
            if not simulated:
                return alerts

        scaler = self._live_scaler if (is_live and self.is_live_calibrated) else self._benchmark_scaler
        model = self._live_model if (is_live and self.is_live_calibrated) else self._benchmark_model
        if scaler is None or model is None:
            return alerts

        X = np.asarray([vec], dtype=float)
        X_scaled = scaler.transform(X)
        score = float(model.decision_function(X_scaled)[0])
        pred = int(model.predict(X_scaled)[0])
        if pred == -1:
            model_tag = "live-baseline" if (is_live and self.is_live_calibrated) else "benchmark"
            alerts.append(self._make_alert(
                ts_str=ts_str,
                level="WARNING",
                metric="ML-DETECT",
                value=round(score, 4),
                message=(
                    f"Isolation Forest ({model_tag}) flagged anomalous behavior "
                    f"(decision score={score:.4f})"
                ),
                rule="ml-isolation-forest",
                source_mode=source_mode,
                dedup_key=f"ml:{model_tag}",
                simulated=simulated,
            ))

        return alerts

    def detect(self, metrics: dict[str, Any]) -> list[dict[str, Any]]:
        """Evaluate all rules and ML detectors on a single telemetry snapshot."""
        ts_str = metrics["timestamp"].strftime("%Y-%m-%d %H:%M:%S")
        source_mode = str(metrics.get("source_mode", "Unknown"))
        alerts: list[dict[str, Any]] = []
        alerts.extend(self._check_thresholds_and_zscore(metrics, ts_str, source_mode))
        alerts.extend(self._check_processes(metrics, ts_str, source_mode))
        alerts.extend(self._check_ml(metrics, ts_str, source_mode))
        return alerts
