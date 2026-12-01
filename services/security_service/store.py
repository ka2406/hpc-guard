"""Хранилище инцидентов: PostgreSQL в кластере и память для тестов."""
from __future__ import annotations

import json
import os
import threading
import time
from typing import Optional

from hpc_common.models import Incident, IncidentStatus


class MemoryStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._items: dict[int, Incident] = {}
        self._next = 1

    def add(self, inc: Incident) -> Incident:
        with self._lock:
            inc.id = self._next
            self._next += 1
            self._items[inc.id] = inc
            return inc

    def get(self, inc_id: int) -> Optional[Incident]:
        return self._items.get(inc_id)

    def update(self, inc: Incident) -> None:
        with self._lock:
            self._items[inc.id] = inc

    def list(self, limit: int = 200) -> list[Incident]:
        return sorted(self._items.values(), key=lambda i: i.id, reverse=True)[:limit]


class PostgresStore:
    """Инциденты хранятся в таблице incidents как JSON-документы с индексируемыми полями."""

    DDL = """CREATE TABLE IF NOT EXISTS incidents (
        id SERIAL PRIMARY KEY,
        node TEXT NOT NULL,
        rule TEXT NOT NULL,
        status TEXT NOT NULL,
        detected_at DOUBLE PRECISION NOT NULL,
        body JSONB NOT NULL)"""

    def __init__(self, dsn: str) -> None:
        import psycopg
        self._psycopg = psycopg
        self._dsn = dsn
        for attempt in range(30):          # ожидание готовности БД при старте пода
            try:
                with psycopg.connect(dsn, autocommit=True) as c:
                    c.execute(self.DDL)
                return
            except psycopg.OperationalError:
                time.sleep(2)
        raise RuntimeError("PostgreSQL недоступен")

    def _conn(self):
        return self._psycopg.connect(self._dsn, autocommit=True)

    def add(self, inc: Incident) -> Incident:
        with self._conn() as c:
            row = c.execute("INSERT INTO incidents(node, rule, status, detected_at, body) VALUES (%s,%s,%s,%s,%s) RETURNING id",
                            (inc.node, inc.rule.value, inc.status.value, inc.detected_at, json.dumps({}))).fetchone()
            inc.id = row[0]
            c.execute("UPDATE incidents SET body=%s WHERE id=%s", (inc.model_dump_json(), inc.id))
        return inc

    def get(self, inc_id: int) -> Optional[Incident]:
        with self._conn() as c:
            row = c.execute("SELECT body FROM incidents WHERE id=%s", (inc_id,)).fetchone()
        return Incident.model_validate(row[0]) if row else None

    def update(self, inc: Incident) -> None:
        with self._conn() as c:
            c.execute("UPDATE incidents SET status=%s, body=%s WHERE id=%s", (inc.status.value, inc.model_dump_json(), inc.id))

    def list(self, limit: int = 200) -> list[Incident]:
        with self._conn() as c:
            rows = c.execute("SELECT body FROM incidents ORDER BY id DESC LIMIT %s", (limit,)).fetchall()
        return [Incident.model_validate(r[0]) for r in rows]


def make_store():
    dsn = os.environ.get("DATABASE_URL")
    return PostgresStore(dsn) if dsn else MemoryStore()
