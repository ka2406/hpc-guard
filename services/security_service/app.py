"""security-service — основной сервис безопасности паттерна HPC-Guard.

Принимает снимки процессов от агентов узлов, сверяет процессы с реестром активных заданий (R1),
оценивает поведение процессов (R2), регистрирует инциденты и передаёт их сервису реагирования.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time

import httpx
from fastapi import Depends, FastAPI, HTTPException
from prometheus_client import Counter, Gauge, Histogram

from hpc_common.models import ActionRequest, Incident, IncidentStatus, Rule, Snapshot
from hpc_common.security import auth_headers, require_service_token
from hpc_common.web import add_common_routes

from .rules import Policy, UsageHistory, evaluate, job_sessions
from .store import make_store

log = logging.getLogger("security-service")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")

REGISTRY_URL = os.environ.get("REGISTRY_URL", "http://job-registry:8000")
RESPONSE_URL = os.environ.get("RESPONSE_URL", "http://response-service:8000")
POLICY_FILE = os.environ.get("POLICY_FILE", "/etc/hpc-guard/policy.json")

INCIDENTS = Counter("hpcguard_incidents_total", "Зарегистрированные инциденты", ["rule", "node"])
DETECTION = Histogram("hpcguard_detection_latency_seconds", "Время от запуска «паразитного» процесса до обнаружения",
                      ["rule"], buckets=(1, 2, 5, 10, 15, 20, 30, 45, 60, 90, 120, 300))
STOLEN_CPU = Counter("hpcguard_stolen_cpu_seconds_total", "Процессорное время, потреблённое процессами-нарушителями", ["node"])
PARASITIC_CPU = Gauge("hpcguard_parasitic_cpu_percent", "Суммарная загрузка CPU процессами-нарушителями в последнем снимке", ["node"])
CHECKED = Counter("hpcguard_processes_checked_total", "Проверенные процессы", ["node"])
SNAPSHOT_TIME = Histogram("hpcguard_snapshot_processing_seconds", "Время обработки снимка сервисом безопасности")
FALSE_POSITIVES = Counter("hpcguard_false_positives_total", "Инциденты, признанные ложными срабатываниями", ["rule"])
REGISTRY_ERRORS = Counter("hpcguard_registry_errors_total", "Ошибки обращения к реестру заданий")


def load_policy() -> Policy:
    try:
        with open(POLICY_FILE, encoding="utf-8") as f:
            return Policy.from_dict(json.load(f))
    except FileNotFoundError:
        log.warning("файл политики %s не найден, используется политика по умолчанию", POLICY_FILE)
        return Policy(system_whitelist=["pause", "uvicorn*", "agent*", "sh", "sleep"])


class SecurityService:
    def __init__(self, store, policy: Policy, http: httpx.AsyncClient | None = None) -> None:
        self.store = store
        self.policy = policy
        self.history = UsageHistory()
        self.http = http
        self.open_keys: dict[tuple[str, int, float], int] = {}   # процесс → открытый инцидент (без дублей)

    async def active_jobs(self, node: str) -> dict[str, dict] | None:
        try:
            r = await self.http.get(f"{REGISTRY_URL}/jobs/active", params={"node": node}, headers=auth_headers(), timeout=5)
            r.raise_for_status()
            return {j["id"]: j for j in r.json()}
        except httpx.HTTPError as e:
            REGISTRY_ERRORS.inc()
            log.error("реестр недоступен: %s", e)
            return None

    async def process_snapshot(self, snap: Snapshot, jobs: dict[str, dict]) -> list[Incident]:
        """Проверка снимка по правилам R1 и R2; возвращает новые инциденты."""
        sessions = job_sessions(snap.processes)
        alive = [(p.pid, p.create_time) for p in snap.processes]
        self.history.forget_missing(snap.node, alive)
        for key in [k for k in self.open_keys if k[0] == snap.node and (k[1], k[2]) not in set(alive)]:
            del self.open_keys[key]
        parasitic_cpu = 0.0
        created: list[Incident] = []
        for p in snap.processes:
            CHECKED.labels(snap.node).inc()
            hist = self.history.add(snap.node, snap.ts, p)
            session_ok = (not p.job_marker) or p.job_marker not in sessions or p.sid in sessions[p.job_marker]
            verdict = evaluate(p, set(jobs), self.policy, hist, job_session_ok=session_ok)
            if not verdict.violation:
                continue
            parasitic_cpu += p.cpu_percent
            key = (snap.node, p.pid, p.create_time)
            if key in self.open_keys:
                continue
            job = jobs.get(p.job_marker or "")
            inc = Incident(node=snap.node, pid=p.pid, process_name=p.name, job_id=p.job_marker,
                           user_id=job["user_id"] if job else None, rule=verdict.rule, score=verdict.score,
                           reasons=verdict.reasons, process_started_at=p.create_time, detected_at=snap.ts)
            inc = self.store.add(inc)
            self.open_keys[key] = inc.id
            INCIDENTS.labels(inc.rule.value, snap.node).inc()
            DETECTION.labels(inc.rule.value).observe(max(0.0, snap.ts - p.create_time))
            STOLEN_CPU.labels(snap.node).inc(p.cpu_time_s)
            created.append(inc)
            log.warning("инцидент %s: %s pid=%s (%s) %s", inc.id, inc.rule.value, p.pid, p.name, verdict.reasons)
        PARASITIC_CPU.labels(snap.node).set(parasitic_cpu)
        return created

    def actions_for(self, inc: Incident) -> list[str]:
        if inc.rule == Rule.R1_OWNERSHIP:
            return ["KILL", "NOTIFY"]
        acts = ["KILL", "CANCEL", "NOTIFY"]
        if self.policy.lock_on_r2 and inc.user_id:
            acts.insert(2, "LOCK")
        return acts

    async def dispatch(self, inc: Incident) -> None:
        inc.status = IncidentStatus.IN_RESPONSE
        self.store.update(inc)
        req = ActionRequest(incident=inc, actions=self.actions_for(inc))
        try:
            r = await self.http.post(f"{RESPONSE_URL}/actions", content=req.model_dump_json(),
                                     headers={**auth_headers(), "Content-Type": "application/json"}, timeout=15)
            r.raise_for_status()
        except httpx.HTTPError as e:
            log.error("сервис реагирования недоступен: %s", e)


def create_app(store=None, policy: Policy | None = None, http: httpx.AsyncClient | None = None) -> FastAPI:
    app = FastAPI(title="security-service")
    svc = SecurityService(store or make_store(), policy or load_policy(), http)
    app.state.svc = svc
    add_common_routes(app, "security-service")

    @app.on_event("startup")
    async def _startup() -> None:
        if svc.http is None:
            svc.http = httpx.AsyncClient()

    @app.post("/snapshots", dependencies=[Depends(require_service_token)])
    async def snapshots(snap: Snapshot) -> dict:
        t0 = time.perf_counter()
        jobs = await svc.active_jobs(snap.node)
        if jobs is None:
            # отказоустойчивость: без реестра решения о завершении процессов не принимаются
            return {"checked": 0, "incidents": [], "degraded": True}
        created = await svc.process_snapshot(snap, jobs)
        for inc in created:
            asyncio.create_task(svc.dispatch(inc))
        SNAPSHOT_TIME.observe(time.perf_counter() - t0)
        return {"checked": len(snap.processes), "incidents": [i.id for i in created]}

    @app.get("/incidents", response_model=list[Incident])
    async def incidents(limit: int = 200) -> list[Incident]:
        return svc.store.list(limit)

    @app.patch("/incidents/{inc_id}", dependencies=[Depends(require_service_token)])
    async def update_incident(inc_id: int, patch: dict) -> Incident:
        inc = svc.store.get(inc_id)
        if not inc:
            raise HTTPException(404, "incident not found")
        if "status" in patch:
            inc.status = IncidentStatus(patch["status"])
            if inc.status == IncidentStatus.FALSE_POSITIVE:
                FALSE_POSITIVES.labels(inc.rule.value).inc()
            if inc.status in (IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE):
                inc.resolved_at = time.time()
        if "action" in patch:
            inc.action = patch["action"]
        svc.store.update(inc)
        return inc

    @app.get("/policy")
    async def get_policy() -> dict:
        return svc.policy.__dict__

    @app.put("/policy", dependencies=[Depends(require_service_token)])
    async def put_policy(body: dict) -> dict:
        svc.policy = Policy.from_dict(body)
        return svc.policy.__dict__

    return app


app = create_app() if os.environ.get("HPC_NO_AUTOAPP") != "1" else None
