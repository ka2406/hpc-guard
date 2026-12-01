"""Эксперименты главы 4: легитимное задание и два сценария атаки через портал, точные метрики из
карточек инцидентов сервиса безопасности и временных рядов Prometheus.

Запуск (кластер развёрнут, порты проброшены на localhost):
    python experiments/run_experiments.py --base http://localhost:8080 \
        --security http://localhost:8001 --prometheus http://localhost:9090 --password <пароль alice>
"""
from __future__ import annotations

import argparse
import json
import statistics
import time
from pathlib import Path

import httpx

OUT = Path(__file__).parent / "results"


def login(base: str, password: str, login_name: str = "alice") -> str:
    r = httpx.post(f"{base}/login", json={"login": login_name, "password": password}, timeout=10)
    r.raise_for_status()
    return r.json()["access_token"]


def submit(base: str, token: str, command: list[str], tag: str, node: str | None = None) -> dict:
    body = {"command": command, "tag": tag}
    if node:
        body["node"] = node
    r = httpx.post(f"{base}/api/jobs", json=body, headers={"Authorization": f"Bearer {token}"}, timeout=15)
    r.raise_for_status()
    return r.json()


def wait_job(base: str, token: str, job_id: str, timeout: float) -> dict:
    h = {"Authorization": f"Bearer {token}"}
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = httpx.get(f"{base}/api/jobs/{job_id}", headers=h, timeout=10)
        if r.status_code == 200:
            doc = r.json()
            if doc["status"] in ("FINISHED", "CANCELLED"):
                return doc
        time.sleep(1)
    return {"status": "TIMEOUT"}


def incidents(security: str) -> list[dict]:
    r = httpx.get(f"{security}/incidents", timeout=10)
    r.raise_for_status()
    return r.json()


def wait_incident(security: str, pid_of_node: str, since: float, timeout: float) -> dict | None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        for inc in incidents(security):
            if inc["node"] == pid_of_node and inc["detected_at"] >= since:
                # дождаться разрешения инцидента для корректного MTTR
                if inc["status"] in ("RESOLVED", "IN_RESPONSE") and inc.get("resolved_at"):
                    return inc
                latest = inc
        time.sleep(1)
    # вернуть хоть что-то, если резолюции не дождались
    for inc in incidents(security):
        if inc["node"] == pid_of_node and inc["detected_at"] >= since:
            return inc
    return None


def promq(prom: str, q: str) -> float | None:
    r = httpx.get(f"{prom}/api/v1/query", params={"query": q}, timeout=10)
    r.raise_for_status()
    res = r.json()["data"]["result"]
    try:
        return float(res[0]["value"][1]) if res else None
    except (ValueError, IndexError):
        return None


def prom_range(prom: str, q: str, start: float, end: float, step: int = 5) -> list[list[float]]:
    r = httpx.get(f"{prom}/api/v1/query_range", params={"query": q, "start": start, "end": end, "step": step}, timeout=15)
    r.raise_for_status()
    res = r.json()["data"]["result"]
    return [[float(t), float(v)] for t, v in res[0]["values"]] if res else []


def mttd_mttr(inc: dict) -> tuple[float | None, float | None]:
    mttd = inc["detected_at"] - inc["process_started_at"] if inc.get("process_started_at") else None
    mttr = inc["resolved_at"] - inc["detected_at"] if inc.get("resolved_at") else None
    return mttd, mttr


def run(a) -> None:
    OUT.mkdir(exist_ok=True)
    token = login(a.base, a.password)
    token_bob = login(a.base, a.password2, "bob")
    res: dict = {"params": {k: v for k, v in vars(a).items() if not k.startswith("password")}}
    print("вход выполнен")

    # 1. Эталонная длительность легитимного обучения
    durs = []
    for i in range(a.repeats):
        j = submit(a.base, token, ["python3", "train.py", "--seconds", str(a.train_seconds), "--dataset-mb", "64"],
                   "train-baseline", node="compute-node-0")
        doc = wait_job(a.base, token, j["job_id"], timeout=a.train_seconds * 3 + 60)
        durs.append(doc.get("duration_s"))
        print(f"  эталон {i + 1}: {doc.get('duration_s')}")
    res["baseline"] = {"durations": durs, "mean": statistics.mean([d for d in durs if d]) if any(durs) else None}

    # 2. Сценарий 1 — процесс-потомок
    t0 = time.time()
    submit(a.base, token, ["python3", "scenario1_orphan.py", "--ttl", "120", "--work", "3"], "attack-orphan",
           node="compute-node-0")
    inc1 = wait_incident(a.security, "compute-node-0", t0, timeout=a.poll * 8 + 40)
    d1, r1 = mttd_mttr(inc1) if inc1 else (None, None)
    res["scenario1"] = {"detected": inc1 is not None, "rule": inc1["rule"] if inc1 else None,
                        "mttd_s": d1, "mttr_s": r1, "action": inc1.get("action") if inc1 else None,
                        "reasons": inc1.get("reasons") if inc1 else None}
    print(f"  сценарий 1: {res['scenario1']}")
    time.sleep(10)

    # 3. Сценарий 2 — скрытый майнер
    t0 = time.time()
    submit(a.base, token_bob, ["python3", "scenario2_miner.py", "--ttl", "120"], "attack-miner", node="compute-node-1")
    inc2 = wait_incident(a.security, "compute-node-1", t0, timeout=a.poll * 10 + 60)
    d2, r2 = mttd_mttr(inc2) if inc2 else (None, None)
    res["scenario2"] = {"detected": inc2 is not None, "rule": inc2["rule"] if inc2 else None,
                        "mttd_s": d2, "mttr_s": r2, "action": inc2.get("action") if inc2 else None,
                        "reasons": inc2.get("reasons") if inc2 else None}
    print(f"  сценарий 2: {res['scenario2']}")

    # 4. Сводные метрики
    res["stolen_cpu_seconds"] = promq(a.prometheus, "sum(hpcguard_stolen_cpu_seconds_total)")
    res["false_positives"] = promq(a.prometheus, "sum(hpcguard_false_positives_total) or vector(0)")
    res["incidents_total"] = promq(a.prometheus, "sum(hpcguard_incidents_total)")
    res["actions"] = {
        "kill_ok": promq(a.prometheus, 'sum(hpcguard_actions_total{action="KILL",result="ok"})'),
        "cancel_ok": promq(a.prometheus, 'sum(hpcguard_actions_total{action="CANCEL",result="ok"})'),
        "lock_ok": promq(a.prometheus, 'sum(hpcguard_actions_total{action="LOCK",result="ok"})'),
    }
    res["parasitic_cpu_series"] = prom_range(a.prometheus, "sum(hpcguard_parasitic_cpu_percent)", t0 - 30, time.time())

    (OUT / "results.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\nсохранено в", OUT / "results.json")
    print(json.dumps({k: v for k, v in res.items() if k != "parasitic_cpu_series"}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--security", required=True)
    ap.add_argument("--prometheus", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--password2", required=True, help="пароль bob")
    ap.add_argument("--train-seconds", type=float, default=30)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--poll", type=int, default=5)
    run(ap.parse_args())
