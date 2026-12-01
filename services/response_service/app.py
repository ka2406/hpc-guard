"""response-service — исполнение мер реагирования паттерна HPC-Guard.

KILL   — завершение процесса через агент узла;
CANCEL — отмена задания в job-service;
LOCK   — блокировка учётной записи в auth-service;
NOTIFY — оповещение администратора (журнал и, при наличии, webhook).
"""
from __future__ import annotations

import logging
import os
import time

import httpx
from fastapi import Depends, FastAPI
from prometheus_client import Counter, Histogram

from hpc_common.models import ActionRequest
from hpc_common.security import auth_headers, require_service_token
from hpc_common.web import add_common_routes

log = logging.getLogger("response-service")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")

AGENT_URL_TEMPLATE = os.environ.get("AGENT_URL_TEMPLATE", "http://{node}.compute-node.gpu-portal.svc.cluster.local:9100")
JOB_SERVICE_URL = os.environ.get("JOB_SERVICE_URL", "http://job-service.gpu-portal.svc.cluster.local:8000")
AUTH_URL = os.environ.get("AUTH_URL", "http://auth-service.gpu-portal.svc.cluster.local:8000")
SECURITY_URL = os.environ.get("SECURITY_URL", "http://security-service:8000")
WEBHOOK_URL = os.environ.get("NOTIFY_WEBHOOK_URL", "")
GRACE_PERIOD_S = float(os.environ.get("GRACE_PERIOD_S", "2"))

ACTIONS = Counter("hpcguard_actions_total", "Выполненные меры реагирования", ["action", "result"])
RESPONSE = Histogram("hpcguard_response_latency_seconds", "Время от обнаружения до устранения", ["rule"],
                     buckets=(0.1, 0.25, 0.5, 1, 2, 3, 5, 10, 20, 30, 60))


class Responder:
    def __init__(self, http: httpx.AsyncClient) -> None:
        self.http = http

    async def _call(self, action: str, method: str, url: str, **kw) -> bool:
        try:
            r = await self.http.request(method, url, headers=auth_headers(), timeout=10, **kw)
            ok = r.status_code < 400
        except httpx.HTTPError as e:
            log.error("%s: %s", action, e)
            ok = False
        ACTIONS.labels(action, "ok" if ok else "error").inc()
        return ok

    async def handle(self, req: ActionRequest) -> dict[str, bool]:
        inc = req.incident
        results: dict[str, bool] = {}
        for action in req.actions:
            if action == "KILL":
                results[action] = await self._call(action, "POST", AGENT_URL_TEMPLATE.format(node=inc.node) + "/kill",
                                                   json={"pid": inc.pid, "create_time": inc.process_started_at,
                                                         "grace_period_s": GRACE_PERIOD_S})
            elif action == "CANCEL" and inc.job_id:
                results[action] = await self._call(action, "POST", f"{JOB_SERVICE_URL}/internal/jobs/{inc.job_id}/cancel")
            elif action == "LOCK" and inc.user_id:
                results[action] = await self._call(action, "POST", f"{AUTH_URL}/internal/users/{inc.user_id}/lock")
            elif action == "NOTIFY":
                log.warning("ОПОВЕЩЕНИЕ: инцидент %s %s узел=%s pid=%s задание=%s пользователь=%s причины=%s",
                            inc.id, inc.rule.value, inc.node, inc.pid, inc.job_id, inc.user_id, inc.reasons)
                if WEBHOOK_URL:
                    results[action] = await self._call(action, "POST", WEBHOOK_URL, json=inc.model_dump(mode="json"))
                else:
                    ACTIONS.labels(action, "ok").inc()
                    results[action] = True
        resolved = results.get("KILL", False)
        RESPONSE.labels(inc.rule.value).observe(max(0.0, time.time() - inc.detected_at))
        await self._call("PATCH_INCIDENT", "PATCH", f"{SECURITY_URL}/incidents/{inc.id}",
                         json={"status": "RESOLVED" if resolved else "IN_RESPONSE", "action": "+".join(k for k, v in results.items() if v)})
        return results


def create_app(http: httpx.AsyncClient | None = None) -> FastAPI:
    app = FastAPI(title="response-service")
    add_common_routes(app, "response-service")
    state = {"responder": Responder(http) if http else None}

    @app.on_event("startup")
    async def _startup() -> None:
        if state["responder"] is None:
            state["responder"] = Responder(httpx.AsyncClient())

    @app.post("/actions", dependencies=[Depends(require_service_token)])
    async def actions(req: ActionRequest) -> dict:
        return {"incident": req.incident.id, "results": await state["responder"].handle(req)}

    return app


app = create_app() if os.environ.get("HPC_NO_AUTOAPP") != "1" else None
