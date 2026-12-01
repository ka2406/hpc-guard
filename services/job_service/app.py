"""job-service — приём заданий обучения, выбор вычислительного узла, учёт статусов."""
from __future__ import annotations

import logging
import os
import time
import uuid

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException
from prometheus_client import Counter, Histogram
from pydantic import BaseModel, Field

from hpc_common.kvstore import make_kv
from hpc_common.models import Job, JobEvent, JobStatus
from hpc_common.security import auth_headers, require_service_token
from hpc_common.web import add_common_routes

log = logging.getLogger("job-service")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")

AUTH_URL = os.environ.get("AUTH_URL", "http://auth-service:8000")
REGISTRY_URL = os.environ.get("REGISTRY_URL", "http://job-registry.hpc-guard.svc.cluster.local:8000")
EXECUTOR_URL_TEMPLATE = os.environ.get("EXECUTOR_URL_TEMPLATE", "http://{node}.compute-node:8001")
NODES = [n for n in os.environ.get("NODES", "compute-node-0,compute-node-1").split(",") if n]

SUBMITTED = Counter("hpcportal_jobs_submitted_total", "Принятые задания", ["tag"])
DURATION = Histogram("hpcportal_job_duration_seconds", "Длительность выполнения заданий", ["tag", "node"],
                     buckets=(5, 10, 15, 20, 30, 45, 60, 90, 120, 180, 240, 300, 600))
CANCELLED = Counter("hpcportal_jobs_cancelled_total", "Задания, отменённые паттерном", ["tag"])


class JobRequest(BaseModel):
    command: list[str] = Field(min_length=1)
    cpu: float = 1.0
    gpu: int = 0
    mem_mb: int = 512
    tag: str = "train"
    node: str | None = None                  # явный выбор узла (для экспериментов главы 4)


class FinishedReport(BaseModel):
    return_code: int
    duration_s: float
    node: str


def create_app(kv=None, http: httpx.AsyncClient | None = None) -> FastAPI:
    app = FastAPI(title="job-service")
    db = kv or make_kv()
    state = {"http": http}
    add_common_routes(app, "job-service")

    def client() -> httpx.AsyncClient:
        if state["http"] is None:
            state["http"] = httpx.AsyncClient()
        return state["http"]

    async def current_user(authorization: str = Header(default="")) -> str:
        r = await client().get(f"{AUTH_URL}/verify", headers={"Authorization": authorization}, timeout=5)
        if r.status_code != 200:
            raise HTTPException(r.status_code, r.json().get("detail", "unauthorized"))
        return r.json()["user"]

    def pick_node() -> str:
        load = {n: 0 for n in NODES}
        for d in db.list("jobs"):
            if d["status"] == JobStatus.RUNNING and d["node"] in load:
                load[d["node"]] += 1
        return min(load, key=load.get)

    async def registry_event(kind: str, job: Job) -> None:
        try:
            await client().post(f"{REGISTRY_URL}/events", content=JobEvent(type=kind, job=job).model_dump_json(),
                                headers={**auth_headers(), "Content-Type": "application/json"}, timeout=5)
        except httpx.HTTPError as e:
            log.error("реестр недоступен: %s", e)

    @app.post("/jobs")
    async def submit(req: JobRequest, user: str = Depends(current_user)) -> dict:
        node = req.node if req.node in NODES else pick_node()
        job = Job(id=uuid.uuid4().hex[:12], user_id=user, node=node, cpu_req=req.cpu, gpu_req=req.gpu,
                  mem_req_mb=req.mem_mb)
        doc = {**job.model_dump(mode="json"), "tag": req.tag, "command": req.command}
        db.put("jobs", job.id, doc)
        await registry_event("job_started", job)          # регистрация до запуска процессов
        try:
            r = await client().post(EXECUTOR_URL_TEMPLATE.format(node=node) + "/run",
                                    json={"job_id": job.id, "user_id": user, "command": req.command},
                                    headers=auth_headers(), timeout=10)
            r.raise_for_status()
        except httpx.HTTPError as e:
            doc["status"] = JobStatus.CANCELLED
            db.put("jobs", job.id, doc)
            await registry_event("job_finished", job)
            raise HTTPException(503, f"узел {node} недоступен: {e}")
        SUBMITTED.labels(req.tag).inc()
        return {"job_id": job.id, "node": node, "status": "RUNNING"}

    @app.get("/jobs/{job_id}")
    async def get_job(job_id: str, user: str = Depends(current_user)) -> dict:
        doc = db.get("jobs", job_id)
        if doc is None or doc["user_id"] != user:
            raise HTTPException(404, "job not found")
        return doc

    @app.get("/jobs")
    async def my_jobs(user: str = Depends(current_user)) -> list[dict]:
        return [d for d in db.list("jobs") if d["user_id"] == user]

    @app.post("/internal/jobs/{job_id}/finished", dependencies=[Depends(require_service_token)])
    async def finished(job_id: str, rep: FinishedReport) -> dict:
        doc = db.get("jobs", job_id)
        if doc is None:
            raise HTTPException(404, "job not found")
        if doc["status"] == JobStatus.RUNNING:
            doc["status"] = JobStatus.FINISHED
        doc.update(finished_at=time.time(), return_code=rep.return_code, duration_s=rep.duration_s)
        db.put("jobs", job_id, doc)
        if doc["status"] == JobStatus.FINISHED:
            DURATION.labels(doc.get("tag", "train"), rep.node).observe(rep.duration_s)
        await registry_event("job_finished", Job.model_validate(doc))
        return {"ok": True}

    @app.post("/internal/jobs/{job_id}/cancel", dependencies=[Depends(require_service_token)])
    async def cancel(job_id: str) -> dict:
        doc = db.get("jobs", job_id)
        if doc is None:
            raise HTTPException(404, "job not found")
        doc["status"] = JobStatus.CANCELLED
        db.put("jobs", job_id, doc)
        CANCELLED.labels(doc.get("tag", "train")).inc()
        try:
            await client().post(EXECUTOR_URL_TEMPLATE.format(node=doc["node"]) + f"/stop/{job_id}",
                                headers=auth_headers(), timeout=10)
        except httpx.HTTPError as e:
            log.error("узел недоступен при отмене: %s", e)
        await registry_event("job_finished", Job.model_validate(doc))
        return {"job_id": job_id, "status": "CANCELLED"}

    return app


app = create_app() if os.environ.get("HPC_NO_AUTOAPP") != "1" else None
