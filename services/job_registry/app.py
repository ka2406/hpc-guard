"""job-registry — реестр активных заданий паттерна HPC-Guard (Redis)."""
from __future__ import annotations

import json
import os

from fastapi import Depends, FastAPI
from prometheus_client import Counter, Gauge

from hpc_common.models import Job, JobEvent, JobStatus
from hpc_common.security import require_service_token
from hpc_common.web import add_common_routes

EVENTS = Counter("hpcguard_registry_events_total", "События заданий", ["type"])
ACTIVE = Gauge("hpcguard_registry_active_jobs", "Число активных заданий", ["node"])


class MemoryBackend:
    def __init__(self) -> None:
        self.jobs: dict[str, str] = {}

    def put(self, job: Job) -> None:
        self.jobs[job.id] = job.model_dump_json()

    def delete(self, job_id: str) -> None:
        self.jobs.pop(job_id, None)

    def all(self) -> list[Job]:
        return [Job.model_validate_json(v) for v in self.jobs.values()]


class RedisBackend:
    KEY = "hpcguard:active_jobs"

    def __init__(self, url: str) -> None:
        import redis
        self.r = redis.Redis.from_url(url, decode_responses=True)

    def put(self, job: Job) -> None:
        self.r.hset(self.KEY, job.id, job.model_dump_json())

    def delete(self, job_id: str) -> None:
        self.r.hdel(self.KEY, job_id)

    def all(self) -> list[Job]:
        return [Job.model_validate_json(v) for v in self.r.hvals(self.KEY)]


def create_app(backend=None) -> FastAPI:
    app = FastAPI(title="job-registry")
    url = os.environ.get("REDIS_URL")
    db = backend or (RedisBackend(url) if url else MemoryBackend())
    add_common_routes(app, "job-registry")

    def refresh_gauge() -> None:
        counts: dict[str, int] = {}
        for j in db.all():
            counts[j.node] = counts.get(j.node, 0) + 1
        ACTIVE.clear()
        for node, n in counts.items():
            ACTIVE.labels(node).set(n)

    @app.post("/events", dependencies=[Depends(require_service_token)])
    async def events(ev: JobEvent) -> dict:
        EVENTS.labels(ev.type).inc()
        if ev.type == "job_started":
            ev.job.status = JobStatus.RUNNING
            db.put(ev.job)
        elif ev.type == "job_finished":
            db.delete(ev.job.id)
        refresh_gauge()
        return {"ok": True}

    @app.get("/jobs/active", response_model=list[Job], dependencies=[Depends(require_service_token)])
    async def active(node: str | None = None) -> list[Job]:
        return [j for j in db.all() if node is None or j.node == node]

    return app


app = create_app() if os.environ.get("HPC_NO_AUTOAPP") != "1" else None
