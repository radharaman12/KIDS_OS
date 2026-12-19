"""SQLite persistence layer for KIDS alerts, metric snapshots, and model evaluation runs."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

import pandas as pd

from detector import PROJECT_ROOT

DEFAULT_DB_PATH = PROJECT_ROOT / "kids.db"


class AlertStorage:
    """Thread-safe SQLite store backing alerts, time-series history, and eval metrics."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    time          TEXT    NOT NULL,
                    last_seen     TEXT    NOT NULL,
                    level         TEXT    NOT NULL,
                    metric        TEXT    NOT NULL,
                    value         REAL    NOT NULL,
                    message       TEXT    NOT NULL,
                    rule          TEXT    NOT NULL,
                    source_mode   TEXT    NOT NULL,
                    dedup_key     TEXT    NOT NULL,
                    pid           INTEGER,
                    simulated     INTEGER NOT NULL DEFAULT 0,
                    repeat_count  INTEGER NOT NULL DEFAULT 1
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(time DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_level ON alerts(level);
                CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule);

                CREATE TABLE IF NOT EXISTS metric_snapshots (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    time            TEXT    NOT NULL,
                    source_mode     TEXT    NOT NULL,
                    cpu             REAL    NOT NULL,
                    memory          REAL    NOT NULL,
                    net_rx          REAL    NOT NULL,
                    net_tx          REAL    NOT NULL,
                    disk            REAL    NOT NULL,
                    proc_count      INTEGER NOT NULL,
                    attack_simulated INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS model_runs (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at    TEXT    NOT NULL,
                    dataset_name  TEXT    NOT NULL,
                    metrics_json  TEXT    NOT NULL
                );
            """)

    def insert_alert(self, alert: dict[str, Any]) -> int:
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT INTO alerts (
                    time, last_seen, level, metric, value, message,
                    rule, source_mode, dedup_key, pid, simulated, repeat_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                """,
                (
                    alert["time"],
                    alert["time"],
                    alert["level"],
                    alert["metric"],
                    float(alert["value"]),
                    alert["message"],
                    alert["rule"],
                    alert.get("source_mode", "Unknown"),
                    alert.get("dedup_key", ""),
                    alert.get("pid"),
                    1 if alert.get("simulated") else 0,
                ),
            )
            return int(cur.lastrowid)

    def increment_repeat(self, alert_id: int, last_seen: str, latest_value: float) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE alerts
                SET repeat_count = repeat_count + 1,
                    last_seen = ?,
                    value = ?
                WHERE id = ?
                """,
                (last_seen, float(latest_value), alert_id),
            )

    def insert_snapshot(self, metrics: dict[str, Any]) -> None:
        ts = metrics["timestamp"].strftime("%Y-%m-%d %H:%M:%S")
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO metric_snapshots (
                    time, source_mode, cpu, memory, net_rx, net_tx,
                    disk, proc_count, attack_simulated
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    str(metrics.get("source_mode", "Unknown")),
                    float(metrics["cpu"]),
                    float(metrics["memory"]),
                    float(metrics["net_rx"]),
                    float(metrics["net_tx"]),
                    float(metrics["disk"]),
                    int(metrics["proc_count"]),
                    1 if metrics.get("attack_simulated") else 0,
                ),
            )
            # Keep recent 5,000 snapshots to keep DB compact
            self._conn.execute(
                """
                DELETE FROM metric_snapshots
                WHERE id NOT IN (
                    SELECT id FROM metric_snapshots ORDER BY id DESC LIMIT 5000
                )
                """
            )

    def record_model_run(self, created_at: str, dataset_name: str, report: dict[str, Any]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO model_runs (created_at, dataset_name, metrics_json) VALUES (?, ?, ?)",
                (created_at, dataset_name, json.dumps(report)),
            )

    def get_alert_counts(self) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT level, COUNT(*) AS cnt FROM alerts GROUP BY level"
            ).fetchall()
        counts = {"TOTAL": 0, "CRITICAL": 0, "WARNING": 0, "INFO": 0}
        for row in rows:
            lvl = row["level"]
            cnt = int(row["cnt"])
            counts["TOTAL"] += cnt
            if lvl in counts:
                counts[lvl] = cnt
        return counts

    def query_alerts(
        self,
        *,
        level: str = "ALL",
        rule: str = "ALL",
        search: str = "",
        pid: int | None = None,
        since: str | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if level != "ALL":
            clauses.append("level = ?")
            params.append(level)
        if rule != "ALL":
            clauses.append("rule = ?")
            params.append(rule)
        if pid is not None:
            clauses.append("pid = ?")
            params.append(int(pid))
        if since:
            clauses.append("time >= ?")
            params.append(since)
        if search.strip():
            clauses.append("(message LIKE ? OR metric LIKE ? OR source_mode LIKE ?)")
            like = f"%{search.strip()}%"
            params.extend([like, like, like])

        sql = "SELECT * FROM alerts"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id DESC"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(int(limit))

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [dict(row) for row in rows]

    def export_alerts_df(self, **filters: Any) -> pd.DataFrame:
        rows = self.query_alerts(limit=None, **filters)
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame(rows)

    def get_recent_snapshots(self, limit: int = 60) -> pd.DataFrame:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM metric_snapshots ORDER BY id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        if not rows:
            return pd.DataFrame()
        df = pd.DataFrame([dict(r) for r in reversed(rows)])
        return df

    def clear_alerts(self) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM alerts")

    def close(self) -> None:
        with self._lock:
            self._conn.close()
