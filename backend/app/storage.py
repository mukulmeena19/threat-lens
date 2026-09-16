from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, text

TABLE_KEYS = {"flows": "flow_id", "alerts": "alert_id", "incidents": "incident_id"}


def key_for_table(table: str) -> str:
    return TABLE_KEYS[table]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Store:
    """Portable SQL repository using SQLite locally or PostgreSQL in deployment."""

    def __init__(self, target: str | Path):
        target_text = str(target)
        if "://" not in target_text:
            path = Path(target_text)
            path.parent.mkdir(parents=True, exist_ok=True)
            target_text = f"sqlite:///{path.as_posix()}"
        connect_args = {"check_same_thread": False} if target_text.startswith("sqlite") else {}
        self.engine = create_engine(target_text, connect_args=connect_args, future=True)
        self.lock = threading.RLock()
        self._create_schema()

    def _create_schema(self) -> None:
        with self.lock, self.engine.begin() as connection:
            connection.execute(text("CREATE TABLE IF NOT EXISTS analyses (id VARCHAR(64) PRIMARY KEY, source_name TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, stats_json TEXT NOT NULL DEFAULT '{}', error TEXT)"))
            connection.execute(text("CREATE TABLE IF NOT EXISTS flows (analysis_id VARCHAR(64) NOT NULL, flow_id VARCHAR(128) NOT NULL, data_json TEXT NOT NULL, PRIMARY KEY (analysis_id, flow_id))"))
            connection.execute(text("CREATE TABLE IF NOT EXISTS alerts (analysis_id VARCHAR(64) NOT NULL, alert_id VARCHAR(128) NOT NULL, data_json TEXT NOT NULL, PRIMARY KEY (analysis_id, alert_id))"))
            connection.execute(text("CREATE TABLE IF NOT EXISTS incidents (analysis_id VARCHAR(64) NOT NULL, incident_id VARCHAR(128) NOT NULL, data_json TEXT NOT NULL, PRIMARY KEY (analysis_id, incident_id))"))
            connection.execute(text("CREATE TABLE IF NOT EXISTS actions (id VARCHAR(64) PRIMARY KEY, incident_id VARCHAR(128) NOT NULL, data_json TEXT NOT NULL)"))

    def create_analysis(self, source_name: str) -> str:
        analysis_id = str(uuid.uuid4()); now = utc_now()
        with self.lock, self.engine.begin() as connection:
            connection.execute(text("INSERT INTO analyses (id, source_name, status, created_at, updated_at, stats_json, error) VALUES (:id, :name, 'queued', :now, :now, '{}', NULL)"), {"id": analysis_id, "name": source_name, "now": now})
        return analysis_id

    def update_analysis(self, analysis_id: str, status: str, stats: dict[str, Any] | None = None, error: str | None = None) -> None:
        with self.lock, self.engine.begin() as connection:
            connection.execute(text("UPDATE analyses SET status=:status, updated_at=:now, stats_json=:stats, error=:error WHERE id=:id"), {"status": status, "now": utc_now(), "stats": json.dumps(stats or {}), "error": error, "id": analysis_id})

    @staticmethod
    def _decode(row: Any) -> dict[str, Any]:
        result = dict(row); result["stats"] = json.loads(result.pop("stats_json")); return result

    def analysis(self, analysis_id: str) -> dict[str, Any] | None:
        with self.lock, self.engine.connect() as connection:
            row = connection.execute(text("SELECT * FROM analyses WHERE id=:id"), {"id": analysis_id}).mappings().first()
        return self._decode(row) if row else None

    def analyses(self) -> list[dict[str, Any]]:
        with self.lock, self.engine.connect() as connection:
            rows = connection.execute(text("SELECT * FROM analyses ORDER BY created_at DESC")).mappings().all()
        return [self._decode(row) for row in rows]

    def analysis_ids(self) -> list[str]:
        with self.lock, self.engine.connect() as connection:
            return [str(row[0]) for row in connection.execute(text("SELECT id FROM analyses ORDER BY created_at DESC")).all()]

    def put_many(self, table: str, analysis_id: str, records: list[dict[str, Any]], key: str) -> None:
        if table not in {"flows", "alerts", "incidents"}:
            raise ValueError("invalid table")
        with self.lock, self.engine.begin() as connection:
            for item in records:
                connection.execute(text(f"INSERT INTO {table} (analysis_id, {key}, data_json) VALUES (:analysis_id, :record_key, :data) ON CONFLICT (analysis_id, {key}) DO UPDATE SET data_json=excluded.data_json"), {"analysis_id": analysis_id, "record_key": item[key], "data": json.dumps(item)})

    def records(self, table: str, analysis_id: str) -> list[dict[str, Any]]:
        if table not in {"flows", "alerts", "incidents"}:
            raise ValueError("invalid table")
        with self.lock, self.engine.connect() as connection:
            rows = connection.execute(text(f"SELECT data_json FROM {table} WHERE analysis_id=:analysis_id ORDER BY {key_for_table(table)}"), {"analysis_id": analysis_id}).all()
        return [json.loads(row[0]) for row in rows]

    def incident_analysis_id(self, incident_id: str) -> str | None:
        with self.lock, self.engine.connect() as connection:
            row = connection.execute(text("SELECT analysis_id FROM incidents WHERE incident_id=:id LIMIT 1"), {"id": incident_id}).first()
        return str(row[0]) if row else None

    def put_action(self, incident_id: str, action: dict[str, Any]) -> None:
        with self.lock, self.engine.begin() as connection:
            connection.execute(text("INSERT INTO actions (id, incident_id, data_json) VALUES (:id, :incident_id, :data)"), {"id": str(uuid.uuid4()), "incident_id": incident_id, "data": json.dumps(action)})
