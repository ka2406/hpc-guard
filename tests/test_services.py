"""Тесты API сервисов паттерна с подменой сетевых вызовов (httpx.MockTransport)."""
import json
import time

import httpx
from fastapi.testclient import TestClient

from hpc_common.models import Incident, Job, JobEvent, ProcessInfo, Rule, Snapshot
from job_registry.app import MemoryBackend, create_app as registry_app
from response_service.app import create_app as response_app
from security_service.app import create_app as security_app
from security_service.rules import Policy
from security_service.store import MemoryStore

H = {"X-Service-Token": "test-token"}
POLICY = Policy(system_whitelist=["pause", "uvicorn"], allowed_egress=["10.0.0.0/8"], threshold=2.0)


def test_service_token_required():
    c = TestClient(registry_app(MemoryBackend()))
    assert c.get("/jobs/active").status_code == 401
    assert c.get("/jobs/active", headers=H).status_code == 200


def test_registry_lifecycle():
    c = TestClient(registry_app(MemoryBackend()))
    job = Job(id="J1", user_id="alice", node="compute-node-0")
    c.post("/events", headers=H, content=JobEvent(type="job_started", job=job).model_dump_json())
    assert [j["id"] for j in c.get("/jobs/active?node=compute-node-0", headers=H).json()] == ["J1"]
    assert c.get("/jobs/active?node=compute-node-1", headers=H).json() == []
    c.post("/events", headers=H, content=JobEvent(type="job_finished", job=job).model_dump_json())
    assert c.get("/jobs/active", headers=H).json() == []


def make_security(active_ids, calls):
    def handler(req: httpx.Request) -> httpx.Response:
        calls.append((req.method, req.url.path))
        if req.url.path == "/jobs/active":
            return httpx.Response(200, json=[{"id": j, "user_id": "alice", "node": "n0"} for j in active_ids])
        return httpx.Response(200, json={"ok": True})
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    store = MemoryStore()
    return TestClient(security_app(store=store, policy=POLICY, http=http)), store


def snapshot(*procs):
    return Snapshot(node="n0", ts=time.time(), processes=list(procs)).model_dump_json()


def test_security_r1_incident_and_dispatch():
    calls = []
    c, store = make_security([], calls)
    p = ProcessInfo(pid=42, ppid=1, sid=42, name="python3", exe="/usr/bin/python3", job_marker="J1",
                    create_time=time.time() - 7)
    r = c.post("/snapshots", headers=H, content=snapshot(p)).json()
    assert len(r["incidents"]) == 1
    inc = store.get(r["incidents"][0])
    assert inc.rule == Rule.R1_OWNERSHIP and inc.pid == 42
    time.sleep(0.1)
    assert ("POST", "/actions") in calls


def test_security_no_duplicate_incidents():
    c, store = make_security([], [])
    p = ProcessInfo(pid=42, ppid=1, sid=42, name="python3", exe="/usr/bin/python3", create_time=1000.0)
    c.post("/snapshots", headers=H, content=snapshot(p))
    r = c.post("/snapshots", headers=H, content=snapshot(p)).json()
    assert r["incidents"] == [] and len(store.list()) == 1


def test_security_legitimate_job_no_incident():
    c, store = make_security(["J1"], [])
    p = ProcessInfo(pid=7, ppid=1, sid=7, name="python3", exe="/usr/bin/python3", job_marker="J1")
    assert c.post("/snapshots", headers=H, content=snapshot(p)).json()["incidents"] == []
    assert store.list() == []


def test_security_degraded_when_registry_down():
    def handler(req):
        raise httpx.ConnectError("down")
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    c = TestClient(security_app(store=MemoryStore(), policy=POLICY, http=http))
    p = ProcessInfo(pid=1, ppid=0, name="x", exe="/x")
    assert c.post("/snapshots", headers=H, content=snapshot(p)).json()["degraded"] is True


def test_response_service_actions():
    calls = []

    def handler(req):
        calls.append((req.method, req.url.path))
        return httpx.Response(200, json={"killed": True})
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    c = TestClient(response_app(http))
    inc = Incident(id=5, node="compute-node-1", pid=99, job_id="J2", user_id="mallory",
                   rule=Rule.R2_BEHAVIOR, detected_at=time.time())
    body = json.dumps({"incident": json.loads(inc.model_dump_json()), "actions": ["KILL", "CANCEL", "LOCK", "NOTIFY"]})
    r = c.post("/actions", headers={**H, "Content-Type": "application/json"}, content=body).json()
    assert r["results"] == {"KILL": True, "CANCEL": True, "LOCK": True, "NOTIFY": True}
    paths = [p for _, p in calls]
    assert "/kill" in paths and "/internal/jobs/J2/cancel" in paths and "/internal/users/mallory/lock" in paths
    assert "/incidents/5" in paths
