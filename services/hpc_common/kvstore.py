"""Простое хранилище документов: PostgreSQL (JSONB) в кластере или память в тестах."""
from __future__ import annotations

import json
import os
import threading
import time
from typing import Optional


class MemoryKV:
    def __init__(self) -> None:
        self._d: dict[tuple[str, str], dict] = {}
        self._lock = threading.Lock()

    def put(self, ns: str, key: str, doc: dict) -> None:
        with self._lock:
            self._d[(ns, key)] = json.loads(json.dumps(doc))

    def get(self, ns: str, key: str) -> Optional[dict]:
        d = self._d.get((ns, key))
        return json.loads(json.dumps(d)) if d is not None else None

    def list(self, ns: str) -> list[dict]:
        return [json.loads(json.dumps(v)) for (n, _), v in self._d.items() if n == ns]


class PostgresKV:
    DDL = "CREATE TABLE IF NOT EXISTS docs (ns TEXT, key TEXT, body JSONB NOT NULL, PRIMARY KEY (ns, key))"

    def __init__(self, dsn: str) -> None:
        import psycopg
        self._psycopg = psycopg
        self._dsn = dsn
        for _ in range(30):
            try:
                with psycopg.connect(dsn, autocommit=True) as c:
                    c.execute(self.DDL)
                return
            except psycopg.OperationalError:
                time.sleep(2)
        raise RuntimeError("PostgreSQL недоступен")

    def _c(self):
        return self._psycopg.connect(self._dsn, autocommit=True)

    def put(self, ns: str, key: str, doc: dict) -> None:
        with self._c() as c:
            c.execute("INSERT INTO docs(ns, key, body) VALUES (%s,%s,%s) "
                      "ON CONFLICT (ns, key) DO UPDATE SET body = EXCLUDED.body", (ns, key, json.dumps(doc)))

    def get(self, ns: str, key: str) -> Optional[dict]:
        with self._c() as c:
            row = c.execute("SELECT body FROM docs WHERE ns=%s AND key=%s", (ns, key)).fetchone()
        return row[0] if row else None

    def list(self, ns: str) -> list[dict]:
        with self._c() as c:
            return [r[0] for r in c.execute("SELECT body FROM docs WHERE ns=%s", (ns,)).fetchall()]


def make_kv():
    dsn = os.environ.get("DATABASE_URL")
    return PostgresKV(dsn) if dsn else MemoryKV()
