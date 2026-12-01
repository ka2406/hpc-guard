"""Правила обнаружения «паразитных» процессов (раздел 2.2 курсовой работы).

R1 — принадлежность: процесс вне белого списка должен иметь метку активного задания узла.
R2 — поведение: score(p) = Σ wᵢ·Iᵢ(p) ≥ θ для процессов, прошедших R1.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import os
from dataclasses import dataclass, field
from typing import Iterable, Optional

from hpc_common.models import ProcessInfo, Rule

INDICATORS = ("I1_name_mismatch", "I2_egress", "I3_usage_without_io", "I4_signature", "I5_outside_tree")


@dataclass
class Policy:
    system_whitelist: list[str] = field(default_factory=list)   # шаблоны имён / путей исполняемых файлов
    allowed_egress: list[str] = field(default_factory=list)     # сети CIDR, куда заданиям можно подключаться
    signatures: list[str] = field(default_factory=list)         # подстроки командной строки известных майнеров
    weights: dict[str, float] = field(default_factory=lambda: {k: 1.0 for k in INDICATORS})
    threshold: float = 2.0
    cpu_busy_percent: float = 80.0                              # загрузка, считающаяся «устойчивой» для I3
    usage_window_s: float = 30.0                                # окно наблюдения для I3
    io_min_mb: float = 1.0                                      # минимальный объём чтения данных за окно для I3
    poll_interval_s: float = 5.0
    grace_period_s: float = 2.0
    lock_on_r2: bool = True

    @classmethod
    def from_dict(cls, d: dict) -> "Policy":
        known = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        p = cls(**known)
        for k in INDICATORS:
            p.weights.setdefault(k, 1.0)
        return p

    def whitelisted(self, proc: ProcessInfo) -> bool:
        for pattern in self.system_whitelist:
            if fnmatch.fnmatch(proc.name, pattern) or (proc.exe and fnmatch.fnmatch(proc.exe, pattern)):
                return True
        return False

    def egress_allowed(self, addr: str) -> bool:
        host = addr.rsplit(":", 1)[0].strip("[]")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        if ip.is_loopback:
            return True
        return any(ip in ipaddress.ip_network(net, strict=False) for net in self.allowed_egress)


@dataclass
class Verdict:
    rule: Optional[Rule]
    score: float = 0.0
    reasons: list[str] = field(default_factory=list)

    @property
    def violation(self) -> bool:
        return self.rule is not None


class UsageHistory:
    """Хранит историю потребления по процессам для индикатора I3 (устойчивость во времени)."""

    def __init__(self) -> None:
        self._data: dict[tuple[str, int, float], list[tuple[float, float, float]]] = {}

    def add(self, node: str, ts: float, p: ProcessInfo) -> list[tuple[float, float, float]]:
        key = (node, p.pid, p.create_time)
        hist = self._data.setdefault(key, [])
        hist.append((ts, p.cpu_percent, p.io_read_mb))
        return hist

    def forget_missing(self, node: str, alive: Iterable[tuple[int, float]]) -> None:
        alive_set = set(alive)
        for key in [k for k in self._data if k[0] == node and (k[1], k[2]) not in alive_set]:
            del self._data[key]


def indicator_values(p: ProcessInfo, policy: Policy, history: list[tuple[float, float, float]],
                     job_session_ok: bool = True) -> dict[str, int]:
    """Вычисляет бинарные индикаторы I1..I5 для процесса."""
    exe_base = os.path.basename(p.exe) if p.exe else ""
    # I1: имя процесса не соответствует исполняемому файлу (маскировка, Т7.1/Т7.10)
    i1 = int(bool(exe_base) and bool(p.name) and not (exe_base.startswith(p.name[:15]) or p.name.startswith(exe_base[:15])))
    # I2: соединения с адресами вне разрешённого списка
    i2 = int(any(not policy.egress_allowed(a) for a in p.remote_addrs))
    # I3: загрузка CPU выше порога в течение окна без чтения данных
    i3 = 0
    if history:
        t_last = history[-1][0]
        window = [h for h in history if t_last - h[0] <= policy.usage_window_s]
        span = t_last - window[0][0]
        if span >= policy.usage_window_s * 0.8 and all(h[1] >= policy.cpu_busy_percent for h in window):
            io_delta = window[-1][2] - window[0][2]
            i3 = int(io_delta < policy.io_min_mb)
    # I4: совпадение с сигнатурами известных майнеров
    low = p.cmdline.lower()
    i4 = int(any(sig.lower() in low for sig in policy.signatures))
    # I5: процесс выполняется вне сеанса задания (setsid/cron), хотя несёт метку задания
    i5 = int(not job_session_ok)
    return dict(zip(INDICATORS, (i1, i2, i3, i4, i5)))


def evaluate(p: ProcessInfo, active_jobs: set[str], policy: Policy,
             history: list[tuple[float, float, float]] | None = None,
             job_session_ok: bool = True) -> Verdict:
    """Проверяет процесс по правилам R1 и R2 (диаграмма деятельности, рисунок 2.7)."""
    if policy.whitelisted(p):
        return Verdict(None)
    if not p.job_marker:
        return Verdict(Rule.R1_OWNERSHIP, reasons=["нет метки задания"])
    if p.job_marker not in active_jobs:
        return Verdict(Rule.R1_OWNERSHIP, reasons=[f"задание {p.job_marker} не активно на узле"])
    ind = indicator_values(p, policy, history or [], job_session_ok)
    score = sum(policy.weights.get(k, 0.0) * v for k, v in ind.items())
    reasons = [k for k, v in ind.items() if v]
    if score >= policy.threshold:
        return Verdict(Rule.R2_BEHAVIOR, score=score, reasons=reasons)
    return Verdict(None, score=score, reasons=reasons)


def job_sessions(processes: list[ProcessInfo]) -> dict[str, set[int]]:
    """Сеансы, в которых выполняются главные процессы заданий (у главного процесса pid == sid)."""
    sessions: dict[str, set[int]] = {}
    for p in processes:
        if p.job_marker and p.pid == p.sid:
            sessions.setdefault(p.job_marker, set()).add(p.sid)
    return sessions
