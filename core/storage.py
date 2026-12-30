"""SQLite persistence for scan runs and regression diff calculation."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional


class ScanStorage:
    """Persists full scan results and supports run-to-run regression diff."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_runs (
                    run_id TEXT PRIMARY KEY,
                    target_type TEXT NOT NULL,
                    target_label TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    gate_threshold REAL NOT NULL,
                    health_score REAL NOT NULL,
                    gate_status TEXT NOT NULL,
                    duration_ms REAL NOT NULL,
                    summary_json TEXT NOT NULL,
                    result_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scan_runs_created ON scan_runs(created_at DESC)"
            )
            conn.commit()
        finally:
            conn.close()

    def save_run(self, result: Dict[str, Any]) -> None:
        summary = result.get("summary") or {}
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO scan_runs (
                    run_id, target_type, target_label, created_at,
                    gate_threshold, health_score, gate_status, duration_ms,
                    summary_json, result_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result["run_id"],
                    result["target_type"],
                    result["target_label"],
                    result["created_at"],
                    float(result.get("gate_threshold", 90.0)),
                    float(result.get("health_score", 0.0)),
                    str(result.get("gate_status", "FAIL")),
                    float(result.get("duration_ms", 0.0)),
                    json.dumps(summary, ensure_ascii=False),
                    json.dumps(result, ensure_ascii=False),
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def list_runs(self, limit: int = 50) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT run_id, target_type, target_label, created_at,
                       gate_threshold, health_score, gate_status, duration_ms, summary_json
                FROM scan_runs
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (max(1, min(int(limit), 200)),),
            ).fetchall()
            out: List[Dict[str, Any]] = []
            for r in rows:
                out.append(
                    {
                        "run_id": r["run_id"],
                        "target_type": r["target_type"],
                        "target_label": r["target_label"],
                        "created_at": r["created_at"],
                        "gate_threshold": r["gate_threshold"],
                        "health_score": r["health_score"],
                        "gate_status": r["gate_status"],
                        "duration_ms": r["duration_ms"],
                        "summary": json.loads(r["summary_json"]),
                    }
                )
            return out
        finally:
            conn.close()

    def get_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT result_json FROM scan_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if not row:
                return None
            return json.loads(row["result_json"])
        finally:
            conn.close()

    def delete_run(self, run_id: str) -> bool:
        conn = self._connect()
        try:
            cur = conn.execute("DELETE FROM scan_runs WHERE run_id = ?", (run_id,))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def diff_runs(self, base_run_id: str, target_run_id: str) -> Dict[str, Any]:
        base = self.get_run(base_run_id)
        target = self.get_run(target_run_id)
        if not base or not target:
            raise FileNotFoundError("指定的对比扫描记录不存在。")

        base_map = {d["fingerprint"]: d for d in (base.get("defects") or [])}
        target_map = {d["fingerprint"]: d for d in (target.get("defects") or [])}

        base_keys = set(base_map.keys())
        target_keys = set(target_map.keys())

        new_defects = [target_map[k] for k in sorted(target_keys - base_keys)]
        fixed_defects = [base_map[k] for k in sorted(base_keys - target_keys)]
        persistent_defects = [target_map[k] for k in sorted(base_keys & target_keys)]

        score_delta = round(float(target.get("health_score", 0.0)) - float(base.get("health_score", 0.0)), 1)
        return {
            "base": {
                "run_id": base["run_id"],
                "target_label": base["target_label"],
                "created_at": base["created_at"],
                "health_score": base["health_score"],
                "gate_status": base["gate_status"],
                "defect_count": len(base_map),
            },
            "target": {
                "run_id": target["run_id"],
                "target_label": target["target_label"],
                "created_at": target["created_at"],
                "health_score": target["health_score"],
                "gate_status": target["gate_status"],
                "defect_count": len(target_map),
            },
            "score_delta": score_delta,
            "gate_transition": f"{base['gate_status']} -> {target['gate_status']}",
            "new_defects": new_defects,
            "fixed_defects": fixed_defects,
            "persistent_defects": persistent_defects,
        }
