"""Модели данных паттерна (соответствуют UML-диаграмме классов, рисунок 2.3)."""
from __future__ import annotations

import time
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class JobStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    FINISHED = "FINISHED"
    CANCELLED = "CANCELLED"


class Rule(str, Enum):
    R1_OWNERSHIP = "R1_OWNERSHIP"
    R2_BEHAVIOR = "R2_BEHAVIOR"


class IncidentStatus(str, Enum):
    OPEN = "OPEN"
    IN_RESPONSE = "IN_RESPONSE"
    RESOLVED = "RESOLVED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class Job(BaseModel):
    id: str
    user_id: str
    node: str
    status: JobStatus = JobStatus.RUNNING
    cpu_req: float = 1.0
    gpu_req: int = 0
    mem_req_mb: int = 512
    started_at: float = Field(default_factory=time.time)
    finished_at: Optional[float] = None

    def is_active(self) -> bool:
        return self.status == JobStatus.RUNNING


class JobEvent(BaseModel):
    type: str                      # job_started | job_finished
    job: Job


class ProcessInfo(BaseModel):
    pid: int
    ppid: int
    pgid: int = 0
    sid: int = 0
    uid: int = 0
    name: str = ""
    exe: str = ""
    cmdline: str = ""
    job_marker: Optional[str] = None
    cpu_percent: float = 0.0
    cpu_time_s: float = 0.0
    rss_mb: float = 0.0
    gpu_mem_mb: float = 0.0
    io_read_mb: float = 0.0
    remote_addrs: list[str] = Field(default_factory=list)
    create_time: float = 0.0


class Snapshot(BaseModel):
    node: str
    ts: float = Field(default_factory=time.time)
    processes: list[ProcessInfo] = Field(default_factory=list)


class Incident(BaseModel):
    id: int = 0
    node: str
    pid: int
    process_name: str = ""
    job_id: Optional[str] = None
    user_id: Optional[str] = None
    rule: Rule
    score: float = 0.0
    reasons: list[str] = Field(default_factory=list)
    status: IncidentStatus = IncidentStatus.OPEN
    process_started_at: float = 0.0
    detected_at: float = Field(default_factory=time.time)
    resolved_at: Optional[float] = None
    action: Optional[str] = None


class ActionRequest(BaseModel):
    incident: Incident
    actions: list[str]              # KILL, CANCEL, LOCK, NOTIFY
