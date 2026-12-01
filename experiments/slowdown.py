"""Эксперимент замедления (глава 4): влияние «паразитного» процесса на длительность легитимного
обучения при активном паттерне и при отключённом реагировании.

Сравниваются три условия на одном узле (общий 1 vCPU исполнителя):
  T0 — обучение без атаки (эталон);
  T_on — обучение одновременно с майнером, паттерн активен (майнер устраняется);
  T_off — то же, но реагирование отключено (response-service=0) — майнер работает всё время.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import time
from pathlib import Path

import httpx

OUT = Path(__file__).parent / "results"
NODE = "compute-node-0"


def kubectl(kc: str, *args: str) -> str:
    return subprocess.run([kc, *args], capture_output=True, text=True).stdout.strip()


def login(base: str, user: str, pw: str) -> str:
    return httpx.post(f"{base}/login", json={"login": user, "password": pw}, timeout=10).json()["access_token"]


def submit(base: str, token: str, command: list[str], tag: str, node: str = NODE) -> str:
    r = httpx.post(f"{base}/api/jobs", json={"command": command, "tag": tag, "node": node},
                   headers={"Authorization": f"Bearer {token}"}, timeout=15)
    r.raise_for_status()
    return r.json()["job_id"]


def wait_duration(base: str, token: str, job_id: str, timeout: float) -> float | None:
    h = {"Authorization": f"Bearer {token}"}
    deadline = time.time() + timeout
    while time.time() < deadline:
        doc = httpx.get(f"{base}/api/jobs/{job_id}", headers=h, timeout=10).json()
        if doc.get("status") in ("FINISHED", "CANCELLED"):
            return doc.get("duration_s")
        time.sleep(1)
    return None


def unlock(auth: str, token: str, user: str) -> None:
    try:
        httpx.post(f"{auth}/internal/users/{user}/unlock", headers={"X-Service-Token": token}, timeout=8)
    except httpx.HTTPError:
        pass


def train_cmd(epochs: int) -> list[str]:
    return ["python3", "train.py", "--epochs", str(epochs), "--dataset-mb", "64"]


def miner_cmd(ttl: float) -> list[str]:
    return ["python3", "scenario2_miner.py", "--ttl", str(ttl), "--pool",
            "stratum+tcp://sink.attack-lab.svc.cluster.local:9999"]


def run(a) -> None:
    OUT.mkdir(exist_ok=True)
    talice = login(a.base, "alice", a.password)
    res = {"epochs": a.epochs}

    # T0 — эталон без атаки
    jid = submit(a.base, talice, train_cmd(a.epochs), "slowdown-baseline")
    res["T0"] = wait_duration(a.base, talice, jid, 600)
    print("T0 =", res["T0"])

    # T_on — паттерн активен
    unlock(a.auth, a.token, "bob")
    tbob = login(a.base, "bob", a.password2)
    submit(a.base, tbob, miner_cmd(300), "slowdown-miner")
    time.sleep(1)
    jid = submit(a.base, talice, train_cmd(a.epochs), "slowdown-protected")
    res["T_on"] = wait_duration(a.base, talice, jid, 900)
    print("T_on =", res["T_on"])
    kubectl(a.kubectl, "-n", "gpu-portal", "delete", "pod", NODE)  # очистка узла
    kubectl(a.kubectl, "-n", "gpu-portal", "rollout", "status", "statefulset/compute-node", "--timeout=180s")

    # T_off — реагирование отключено
    kubectl(a.kubectl, "-n", "hpc-guard", "scale", "deploy/response-service", "--replicas=0")
    time.sleep(5)
    unlock(a.auth, a.token, "bob")
    tbob = login(a.base, "bob", a.password2)
    submit(a.base, tbob, miner_cmd(300), "slowdown-miner")
    time.sleep(1)
    jid = submit(a.base, talice, train_cmd(a.epochs), "slowdown-unprotected")
    res["T_off"] = wait_duration(a.base, talice, jid, 900)
    print("T_off =", res["T_off"])
    kubectl(a.kubectl, "-n", "hpc-guard", "scale", "deploy/response-service", "--replicas=1")
    kubectl(a.kubectl, "-n", "gpu-portal", "delete", "pod", NODE)
    kubectl(a.kubectl, "-n", "hpc-guard", "rollout", "status", "deploy/response-service", "--timeout=120s")

    if res["T0"] and res["T_on"] and res["T_off"]:
        res["slowdown_on"] = round(res["T_on"] / res["T0"], 3)
        res["slowdown_off"] = round(res["T_off"] / res["T0"], 3)
    (OUT / "slowdown.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--auth", required=True)
    ap.add_argument("--token", required=True)
    ap.add_argument("--kubectl", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--password2", required=True)
    ap.add_argument("--epochs", type=int, default=1500)
    run(ap.parse_args())
