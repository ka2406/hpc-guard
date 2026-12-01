"""executor — исполнитель заданий вычислительного узла (эмуляция slurmd).

Запускает главный процесс задания в отдельной группе процессов с меткой HPC_JOB_ID и по окончании
задания завершает эту группу — так работает учёт процессов по группе (таблица 1.2 курсовой работы).
Процесс, создавший новый сеанс (setsid), из группы выпадает и переживает задание.
"""
from __future__ import annotations

import asyncio
import logging
import os
import signal
import socket
import subprocess
import time

import httpx
from fastapi import Depends, FastAPI, HTTPException
from prometheus_client import Counter, Gauge
from pydantic import BaseModel, Field

from hpc_common.security import auth_headers, require_service_token
from hpc_common.web import add_common_routes

log = logging.getLogger("executor")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")

NODE = os.environ.get("NODE_NAME", socket.gethostname())
JOB_SERVICE_URL = os.environ.get("JOB_SERVICE_URL", "http://job-service:8000")
WORKDIR = os.environ.get("JOB_WORKDIR", "/opt/jobs")

RUNNING = Gauge("hpcportal_executor_running_jobs", "Задания, выполняемые на узле", ["node"])
FINISHED = Counter("hpcportal_executor_finished_total", "Завершённые задания", ["node", "result"])


class RunRequest(BaseModel):
    job_id: str
    user_id: str
    command: list[str] = Field(min_length=1)
    env: dict[str, str] = Field(default_factory=dict)


class Executor:
    def __init__(self) -> None:
        self.procs: dict[str, subprocess.Popen] = {}

    def start(self, req: RunRequest) -> int:
        env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
               "HOME": "/tmp", "HPC_JOB_ID": req.job_id, "HPC_USER": req.user_id, **req.env}
        proc = subprocess.Popen(req.command, cwd=WORKDIR, env=env, start_new_session=True,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs[req.job_id] = proc
        RUNNING.labels(NODE).set(len(self.procs))
        return proc.pid

    def kill_group(self, job_id: str) -> None:
        proc = self.procs.get(job_id)
        if proc is None:
            return
        try:
            os.killpg(proc.pid, signal.SIGKILL)      # учёт по группе процессов (PGID = PID главного процесса)
        except ProcessLookupError:
            pass


def create_app() -> FastAPI:
    app = FastAPI(title="executor")
    add_common_routes(app, "executor")
    ex = Executor()

    async def watch(job_id: str) -> None:
        proc = ex.procs[job_id]
        t0 = time.time()
        rc = await asyncio.to_thread(proc.wait)
        ex.kill_group(job_id)                      # очистка группы процессов задания
        ex.procs.pop(job_id, None)
        RUNNING.labels(NODE).set(len(ex.procs))
        FINISHED.labels(NODE, "ok" if rc == 0 else "error").inc()
        async with httpx.AsyncClient() as http:
            try:
                await http.post(f"{JOB_SERVICE_URL}/internal/jobs/{job_id}/finished",
                                json={"return_code": rc, "duration_s": time.time() - t0, "node": NODE},
                                headers=auth_headers(), timeout=10)
            except httpx.HTTPError as e:
                log.error("job-service недоступен: %s", e)

    @app.post("/run", dependencies=[Depends(require_service_token)])
    async def run(req: RunRequest) -> dict:
        if req.job_id in ex.procs:
            raise HTTPException(409, "job already running")
        pid = ex.start(req)
        asyncio.create_task(watch(req.job_id))
        log.info("задание %s запущено, pid=%s", req.job_id, pid)
        return {"job_id": req.job_id, "pid": pid, "node": NODE}

    @app.post("/stop/{job_id}", dependencies=[Depends(require_service_token)])
    async def stop(job_id: str) -> dict:
        ex.kill_group(job_id)
        return {"job_id": job_id, "stopped": True}

    return app


app = create_app() if os.environ.get("HPC_NO_AUTOAPP") != "1" else None
