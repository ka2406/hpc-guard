"""node-agent — агент вычислительного узла паттерна HPC-Guard.

Каждые POLL_INTERVAL_S секунд собирает снимок процессов узла и передаёт его сервису безопасности;
по команде сервиса реагирования завершает процесс.
"""
from __future__ import annotations

import asyncio
import logging
import os
import socket
import time

import httpx
from fastapi import Depends, FastAPI
from prometheus_client import Counter, Gauge, Histogram
from pydantic import BaseModel

from hpc_common.security import auth_headers, require_service_token
from hpc_common.web import add_common_routes

from .collector import Collector, kill_process

log = logging.getLogger("node-agent")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")

NODE = os.environ.get("NODE_NAME", socket.gethostname())
SECURITY_URL = os.environ.get("SECURITY_URL", "http://security-service.hpc-guard.svc.cluster.local:8000")
POLL_INTERVAL_S = float(os.environ.get("POLL_INTERVAL_S", "5"))

SNAPSHOTS = Counter("hpcguard_agent_snapshots_total", "Отправленные снимки", ["node", "result"])
COLLECT_TIME = Histogram("hpcguard_agent_collect_seconds", "Время сбора снимка", ["node"])
PROCS = Gauge("hpcguard_agent_processes", "Число процессов на узле", ["node"])
NODE_CPU = Gauge("hpcguard_node_cpu_percent", "Суммарная загрузка CPU процессами узла", ["node"])
KILLS = Counter("hpcguard_agent_kills_total", "Завершённые процессы", ["node", "result"])


class KillRequest(BaseModel):
    pid: int
    create_time: float | None = None
    grace_period_s: float = 2.0


def create_app() -> FastAPI:
    app = FastAPI(title="node-agent")
    add_common_routes(app, "node-agent")
    collector = Collector(NODE)

    async def loop() -> None:
        async with httpx.AsyncClient() as http:
            while True:
                t0 = time.perf_counter()
                snap = await asyncio.to_thread(collector.snapshot)
                COLLECT_TIME.labels(NODE).observe(time.perf_counter() - t0)
                PROCS.labels(NODE).set(len(snap.processes))
                NODE_CPU.labels(NODE).set(sum(p.cpu_percent for p in snap.processes))
                try:
                    r = await http.post(f"{SECURITY_URL}/snapshots", content=snap.model_dump_json(),
                                        headers={**auth_headers(), "Content-Type": "application/json"}, timeout=10)
                    SNAPSHOTS.labels(NODE, "ok" if r.status_code < 400 else "error").inc()
                except httpx.HTTPError as e:
                    SNAPSHOTS.labels(NODE, "error").inc()
                    log.error("сервис безопасности недоступен: %s", e)
                await asyncio.sleep(max(0.0, POLL_INTERVAL_S - (time.perf_counter() - t0)))

    @app.on_event("startup")
    async def _startup() -> None:
        if os.environ.get("AGENT_DISABLE_LOOP") != "1":
            asyncio.create_task(loop())

    @app.post("/kill", dependencies=[Depends(require_service_token)])
    async def kill(req: KillRequest) -> dict:
        res = await asyncio.to_thread(kill_process, req.pid, req.create_time, req.grace_period_s)
        KILLS.labels(NODE, "ok" if res.get("killed") else "skipped").inc()
        log.warning("завершение процесса: %s", res)
        return res

    return app


app = create_app() if os.environ.get("HPC_NO_AUTOAPP") != "1" else None
