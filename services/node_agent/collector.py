"""Сбор сведений о процессах узла (агент node-agent)."""
from __future__ import annotations

import os
import time

import psutil

from hpc_common.models import ProcessInfo, Snapshot

JOB_MARKER_ENV = "HPC_JOB_ID"
MB = 1024 * 1024


def _gpu_memory_by_pid() -> dict[int, float]:
    """Память GPU по процессам через NVML; на узлах без NVIDIA GPU возвращает пустой словарь."""
    try:
        import pynvml  # type: ignore
    except ImportError:
        return {}
    try:
        pynvml.nvmlInit()
        usage: dict[int, float] = {}
        for i in range(pynvml.nvmlDeviceGetCount()):
            h = pynvml.nvmlDeviceGetHandleByIndex(i)
            for pr in pynvml.nvmlDeviceGetComputeRunningProcesses(h):
                usage[pr.pid] = usage.get(pr.pid, 0.0) + (pr.usedGpuMemory or 0) / MB
        return usage
    except Exception:  # noqa: BLE001 — отсутствие драйвера не должно останавливать агент
        return {}


class Collector:
    """Формирует снимок процессов; хранит объекты Process между вызовами для расчёта загрузки CPU."""

    def __init__(self, node: str, exclude_pids: set[int] | None = None) -> None:
        self.node = node
        self.exclude = exclude_pids or {os.getpid()}
        self._procs: dict[int, psutil.Process] = {}

    def _proc(self, pid: int) -> psutil.Process:
        p = self._procs.get(pid)
        if p is None or not p.is_running():
            p = psutil.Process(pid)
            p.cpu_percent(None)          # первый вызов задаёт точку отсчёта
            self._procs[pid] = p
        return p

    def info(self, p: psutil.Process) -> ProcessInfo | None:
        try:
            with p.oneshot():
                env = {}
                try:
                    env = p.environ()
                except (psutil.AccessDenied, psutil.ZombieProcess):
                    pass
                try:
                    io = p.io_counters()
                    read_mb = getattr(io, "read_chars", io.read_bytes) / MB
                except (psutil.AccessDenied, AttributeError):
                    read_mb = 0.0
                try:
                    remote = [f"{c.raddr.ip}:{c.raddr.port}" for c in p.net_connections(kind="inet") if c.raddr]
                except (psutil.AccessDenied, AttributeError):
                    remote = []
                try:
                    exe = p.exe()
                except (psutil.AccessDenied, psutil.ZombieProcess):
                    exe = ""
                pgid = os.getpgid(p.pid) if hasattr(os, "getpgid") else 0
                sid = os.getsid(p.pid) if hasattr(os, "getsid") else 0
                try:
                    uid = p.uids().real
                except AttributeError:      # Windows: uids() недоступен
                    uid = 0
                ct = p.cpu_times()
                return ProcessInfo(pid=p.pid, ppid=p.ppid(), pgid=pgid, sid=sid, uid=uid,
                                   name=p.name(), exe=exe, cmdline=" ".join(p.cmdline())[:1000],
                                   job_marker=env.get(JOB_MARKER_ENV), cpu_percent=p.cpu_percent(None),
                                   cpu_time_s=ct.user + ct.system, rss_mb=p.memory_info().rss / MB,
                                   io_read_mb=read_mb, remote_addrs=remote, create_time=p.create_time())
        except (psutil.NoSuchProcess, psutil.ZombieProcess, ProcessLookupError):
            return None

    def snapshot(self) -> Snapshot:
        gpu = _gpu_memory_by_pid()
        out: list[ProcessInfo] = []
        seen: set[int] = set()
        for pid in psutil.pids():
            if pid in self.exclude or pid == 0:
                continue
            try:
                info = self.info(self._proc(pid))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            if info:
                info.gpu_mem_mb = gpu.get(pid, 0.0)
                out.append(info)
                seen.add(pid)
        for pid in [p for p in self._procs if p not in seen]:
            del self._procs[pid]
        return Snapshot(node=self.node, ts=time.time(), processes=out)


def kill_process(pid: int, create_time: float | None, grace_period_s: float) -> dict:
    """Завершает процесс и его потомков: SIGTERM, ожидание, затем SIGKILL.

    Сверка времени создания защищает от завершения постороннего процесса при повторном использовании PID.
    """
    try:
        proc = psutil.Process(pid)
        if create_time and abs(proc.create_time() - create_time) > 1.0:
            return {"pid": pid, "killed": False, "reason": "pid reused"}
        victims = proc.children(recursive=True) + [proc]
    except psutil.NoSuchProcess:
        return {"pid": pid, "killed": True, "reason": "already exited"}
    for v in victims:
        try:
            v.terminate()
        except psutil.NoSuchProcess:
            pass
    _, alive = psutil.wait_procs(victims, timeout=grace_period_s)
    for v in alive:
        try:
            v.kill()
        except psutil.NoSuchProcess:
            pass
    psutil.wait_procs(alive, timeout=2)
    return {"pid": pid, "killed": True, "victims": len(victims), "forced": len(alive)}
