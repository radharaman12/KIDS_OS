"""Offline ML training & evaluation pipeline for KIDS.

Supports either:
  1. An external labeled CSV via `--dataset path/to/file.csv` containing columns:
     cpu, memory, net_rx, net_tx, disk, label (0=normal, 1=attack)
  2. A reproducible multi-scenario synthetic benchmark (default, clearly labeled
     as synthetic in eval_report.json) when no external dataset is supplied.

Usage:
    python3 train_model.py
    python3 train_model.py --dataset my_labeled_trace.csv
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.preprocessing import StandardScaler

from database import AlertStorage
from detector import PROJECT_ROOT, load_rules_config


def generate_synthetic_benchmark(n_samples: int = 4000, seed: int = 42) -> pd.DataFrame:
    """Create a reproducible multi-scenario telemetry benchmark with labeled attacks.

    Includes a low-and-slow combined anomaly scenario where individual metrics remain
    under static thresholds so the comparison between rule-based and ML detection is
    informative and realistic.
    """
    rng = np.random.default_rng(seed)
    t = np.linspace(0, 12 * np.pi, n_samples)
    diurnal = np.sin(t)

    cpu = np.clip(rng.normal(34 + 6 * diurnal, 7.0, n_samples), 0, 100)
    memory = np.clip(rng.normal(54 + 4 * diurnal, 4.5, n_samples), 0, 100)
    net_rx = np.clip(rng.normal(145 + 25 * diurnal, 28.0, n_samples), 0, None)
    net_tx = np.clip(rng.normal(78 + 15 * diurnal, 18.0, n_samples), 0, None)
    disk = np.clip(rng.normal(38 + 5 * diurnal, 7.0, n_samples), 0, 100)
    labels = np.zeros(n_samples, dtype=int)
    scenarios = np.full(n_samples, "normal", dtype=object)

    # Inject multi-tick attack bursts across the full timeline (train/val/test)
    attack_types = ["cryptominer", "ddos_rx", "exfiltration_tx", "disk_thrash", "low_and_slow"]
    cursor = 80
    type_idx = 0
    while cursor + 30 < n_samples:
        duration = int(rng.integers(10, 22))
        end = min(cursor + duration, n_samples)
        kind = attack_types[type_idx % len(attack_types)]
        type_idx += 1

        if kind == "cryptominer":
            cpu[cursor:end] = np.clip(rng.normal(91, 5, end - cursor), 0, 100)
            memory[cursor:end] = np.clip(rng.normal(76, 6, end - cursor), 0, 100)
        elif kind == "ddos_rx":
            net_rx[cursor:end] = np.clip(rng.normal(920, 110, end - cursor), 0, None)
            cpu[cursor:end] = np.clip(rng.normal(68, 9, end - cursor), 0, 100)
        elif kind == "exfiltration_tx":
            net_tx[cursor:end] = np.clip(rng.normal(760, 90, end - cursor), 0, None)
            disk[cursor:end] = np.clip(rng.normal(74, 8, end - cursor), 0, 100)
        elif kind == "disk_thrash":
            disk[cursor:end] = np.clip(rng.normal(93, 4, end - cursor), 0, 100)
            cpu[cursor:end] = np.clip(rng.normal(66, 8, end - cursor), 0, 100)
        else:
            # Low-and-slow correlated anomaly: stays under single-metric warning limits
            cpu[cursor:end] = np.clip(rng.normal(69, 3, end - cursor), 0, 100)
            memory[cursor:end] = np.clip(rng.normal(78, 3, end - cursor), 0, 100)
            net_rx[cursor:end] = np.clip(rng.normal(420, 25, end - cursor), 0, None)
            net_tx[cursor:end] = np.clip(rng.normal(330, 25, end - cursor), 0, None)
            disk[cursor:end] = np.clip(rng.normal(72, 4, end - cursor), 0, 100)

        labels[cursor:end] = 1
        scenarios[cursor:end] = kind
        cursor = end + int(rng.integers(95, 165))

    return pd.DataFrame({
        "cpu": np.round(cpu, 2),
        "memory": np.round(memory, 2),
        "net_rx": np.round(net_rx, 2),
        "net_tx": np.round(net_tx, 2),
        "disk": np.round(disk, 2),
        "label": labels,
        "scenario": scenarios,
    })


def _compute_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_score: np.ndarray | None = None,
) -> dict[str, Any]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    out: dict[str, Any] = {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "fpr": round(fpr, 4),
        "roc_auc": None,
        "pr_auc": None,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }
    if y_score is not None and len(np.unique(y_true)) > 1:
        out["roc_auc"] = round(float(roc_auc_score(y_true, y_score)), 4)
        out["pr_auc"] = round(float(average_precision_score(y_true, y_score)), 4)
    return out


def _downsample_roc(y_true: np.ndarray, y_score: np.ndarray, max_points: int = 80) -> list[dict[str, float]]:
    if len(np.unique(y_true)) < 2:
        return []
    fpr, tpr, _ = roc_curve(y_true, y_score)
    if len(fpr) > max_points:
        idx = np.linspace(0, len(fpr) - 1, max_points, dtype=int)
        fpr = fpr[idx]
        tpr = tpr[idx]
    return [{"fpr": round(float(x), 4), "tpr": round(float(y), 4)} for x, y in zip(fpr, tpr, strict=True)]


def _threshold_predict(df: pd.DataFrame, thresholds: dict[str, Any], features: list[str]) -> tuple[np.ndarray, np.ndarray]:
    """Apply rules.yaml warning thresholds as a baseline detector."""
    ratios = []
    triggered = np.zeros(len(df), dtype=int)
    for feat in features:
        if feat in thresholds:
            warn = float(thresholds[feat]["warning"])
            vals = df[feat].to_numpy(dtype=float)
            triggered = np.logical_or(triggered, vals >= warn)
            ratios.append(vals / max(warn, 1e-6))
    score = np.max(np.column_stack(ratios), axis=1) if ratios else np.zeros(len(df))
    return triggered.astype(int), score


def train_and_evaluate(
    dataset_path: Path | str | None = None,
    *,
    config_path: Path | str | None = None,
    save_sample_replay: bool = True,
    record_to_db: bool = True,
) -> dict[str, Any]:
    """Run chronological train/val/test evaluation and persist model artifacts."""
    cfg = load_rules_config(config_path)
    features: list[str] = list(cfg["ml"]["features"])
    seed = int(cfg["ml"].get("random_state", 42))
    contamination = float(cfg["ml"].get("contamination", 0.05))

    if dataset_path is not None:
        csv_path = Path(dataset_path)
        df = pd.read_csv(csv_path)
        required = {*features, "label"}
        missing = required - set(df.columns)
        if missing:
            raise ValueError(f"Dataset missing required columns: {sorted(missing)}")
        dataset_name = csv_path.name
        source_type = "external-csv"
    else:
        df = generate_synthetic_benchmark(n_samples=4000, seed=seed)
        dataset_name = "Built-in multi-scenario synthetic benchmark (n=4000, seed=42)"
        source_type = "synthetic-benchmark"

    # Chronological 60 / 20 / 20 split (avoids temporal leakage)
    n = len(df)
    train_end = int(n * 0.60)
    val_end = int(n * 0.80)
    train_df = df.iloc[:train_end].reset_index(drop=True)
    val_df = df.iloc[train_end:val_end].reset_index(drop=True)
    test_df = df.iloc[val_end:].reset_index(drop=True)

    X_train_full = train_df[features].to_numpy(dtype=float)
    y_train_full = train_df["label"].to_numpy(dtype=int)
    # Unsupervised Isolation Forest is trained strictly on normal baseline samples
    X_train_normal = X_train_full[y_train_full == 0]
    if len(X_train_normal) < 20:
        raise ValueError("Not enough normal samples (label=0) in training split.")

    X_val = val_df[features].to_numpy(dtype=float)
    y_val = val_df["label"].to_numpy(dtype=int)
    X_test = test_df[features].to_numpy(dtype=float)
    y_test = test_df["label"].to_numpy(dtype=int)

    scaler = StandardScaler()
    X_train_norm_s = scaler.fit_transform(X_train_normal)
    X_train_full_s = scaler.transform(X_train_full)
    X_val_s = scaler.transform(X_val)
    X_test_s = scaler.transform(X_test)

    # 1. Static Threshold baseline (from config/rules.yaml)
    thr_pred, thr_score = _threshold_predict(test_df, cfg["thresholds"], features)
    thr_metrics = _compute_metrics(y_test, thr_pred, thr_score)

    # 2. Isolation Forest (unsupervised)
    iso = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        random_state=seed,
    )
    iso.fit(X_train_norm_s)
    # Higher score = more anomalous
    iso_test_score = -iso.decision_function(X_test_s)
    iso_test_pred = (iso.predict(X_test_s) == -1).astype(int)
    iso_metrics = _compute_metrics(y_test, iso_test_pred, iso_test_score)

    # Validate score threshold tuning on validation split for reference
    iso_val_score = -iso.decision_function(X_val_s)
    best_thr = 0.0
    best_val_f1 = -1.0
    for cand in np.quantile(iso_val_score, np.linspace(0.70, 0.98, 29)):
        f1 = f1_score(y_val, (iso_val_score >= cand).astype(int), zero_division=0)
        if f1 > best_val_f1:
            best_val_f1 = float(f1)
            best_thr = float(cand)
    iso_tuned_pred = (iso_test_score >= best_thr).astype(int)
    iso_tuned_metrics = _compute_metrics(y_test, iso_tuned_pred, iso_test_score)

    # 3. Random Forest (supervised reference upper bound)
    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=10,
        class_weight="balanced",
        random_state=seed,
    )
    rf.fit(X_train_full_s, y_train_full)
    rf_proba = rf.predict_proba(X_test_s)[:, 1]
    rf_pred = (rf_proba >= 0.5).astype(int)
    rf_metrics = _compute_metrics(y_test, rf_pred, rf_proba)

    # Save trained Isolation Forest artifact
    model_path = PROJECT_ROOT / cfg["ml"]["model_path"]
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": iso,
            "scaler": scaler,
            "features": features,
            "dataset_name": dataset_name,
            "source_type": source_type,
            "random_state": seed,
            "contamination": contamination,
            "sklearn_version": sklearn.__version__,
        },
        model_path,
    )

    scenario_counts = (
        {str(k): int(v) for k, v in df["scenario"].value_counts().items()}
        if "scenario" in df.columns
        else {"normal": int((df["label"] == 0).sum()), "attack": int((df["label"] == 1).sum())}
    )

    created_at = datetime.now(UTC).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    report: dict[str, Any] = {
        "created_at": created_at,
        "dataset_name": dataset_name,
        "source_type": source_type,
        "features": features,
        "split": {
            "strategy": "chronological 60/20/20",
            "train_rows": len(train_df),
            "train_normal_rows": len(X_train_normal),
            "val_rows": len(val_df),
            "test_rows": len(test_df),
            "test_attack_rate": round(float(y_test.mean()), 4),
        },
        "scenario_counts": scenario_counts,
        "models": {
            "Threshold Rules (rules.yaml)": thr_metrics,
            "Isolation Forest (default)": iso_metrics,
            "Isolation Forest (val-tuned)": iso_tuned_metrics,
            "Random Forest (supervised ref)": rf_metrics,
        },
        "roc_curves": {
            "Threshold Rules": _downsample_roc(y_test, thr_score),
            "Isolation Forest": _downsample_roc(y_test, iso_test_score),
            "Random Forest": _downsample_roc(y_test, rf_proba),
        },
        "val_tuned_threshold": round(best_thr, 4),
    }

    report_path = PROJECT_ROOT / cfg["ml"]["eval_report_path"]
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Save a compact held-out slice for immediate CSV Replay demos
    if save_sample_replay:
        replay_dir = PROJECT_ROOT / "models"
        replay_path = replay_dir / "sample_replay.csv"
        test_df.head(200).to_csv(replay_path, index=False)

    if record_to_db:
        storage = AlertStorage()
        try:
            storage.record_model_run(created_at, dataset_name, report)
        finally:
            storage.close()

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and evaluate KIDS anomaly detectors.")
    parser.add_argument(
        "--dataset",
        type=str,
        default=None,
        help="Optional path to labeled CSV (cpu,memory,net_rx,net_tx,disk,label).",
    )
    args = parser.parse_args()
    report = train_and_evaluate(dataset_path=args.dataset)
    print(f"Dataset: {report['dataset_name']} ({report['source_type']})")
    print(f"Split:   {report['split']}")
    for name, m in report["models"].items():
        print(
            f"  {name:32s} | P={m['precision']:.3f} R={m['recall']:.3f} "
            f"F1={m['f1']:.3f} FPR={m['fpr']:.3f} AUC={m['roc_auc']}"
        )


if __name__ == "__main__":
    main()
