"""Модульные тесты правил R1 и R2 (security-service/rules.py)."""
from hpc_common.models import ProcessInfo, Rule
from security_service.rules import Policy, evaluate, indicator_values, job_sessions

POLICY = Policy(system_whitelist=["pause", "uvicorn"], allowed_egress=["10.0.0.0/8"],
                signatures=["test-signature"], threshold=2.0, cpu_busy_percent=80, usage_window_s=30, io_min_mb=1)


def proc(**kw) -> ProcessInfo:
    base = dict(pid=100, ppid=1, pgid=100, sid=100, name="python3", exe="/usr/bin/python3",
                cmdline="python3 train.py", job_marker="J1")
    base.update(kw)
    return ProcessInfo(**base)


def test_whitelisted_process_is_ignored():
    assert not evaluate(proc(name="pause", exe="/pause", job_marker=None), set(), POLICY).violation


def test_r1_process_without_marker():
    v = evaluate(proc(job_marker=None), {"J1"}, POLICY)
    assert v.rule == Rule.R1_OWNERSHIP


def test_r1_marker_of_finished_job():
    v = evaluate(proc(job_marker="J1"), {"J2"}, POLICY)
    assert v.rule == Rule.R1_OWNERSHIP


def test_legitimate_process_of_active_job_passes():
    v = evaluate(proc(), {"J1"}, POLICY)
    assert not v.violation and v.score == 0


def test_indicator_name_mismatch():
    ind = indicator_values(proc(name="python3", exe="/tmp/other-binary"), POLICY, [])
    assert ind["I1_name_mismatch"] == 1


def test_indicator_egress():
    assert indicator_values(proc(remote_addrs=["203.0.113.5:4000"]), POLICY, [])["I2_egress"] == 1
    assert indicator_values(proc(remote_addrs=["10.1.2.3:5432"]), POLICY, [])["I2_egress"] == 0
    assert indicator_values(proc(remote_addrs=["127.0.0.1:8000"]), POLICY, [])["I2_egress"] == 0


def test_indicator_usage_without_io():
    busy_no_io = [(t, 95.0, 5.0) for t in range(0, 31, 5)]
    busy_with_io = [(t, 95.0, 5.0 + t) for t in range(0, 31, 5)]
    short = [(t, 95.0, 5.0) for t in range(0, 11, 5)]
    assert indicator_values(proc(), POLICY, busy_no_io)["I3_usage_without_io"] == 1
    assert indicator_values(proc(), POLICY, busy_with_io)["I3_usage_without_io"] == 0
    assert indicator_values(proc(), POLICY, short)["I3_usage_without_io"] == 0


def test_indicator_signature_and_session():
    ind = indicator_values(proc(cmdline="run TEST-SIGNATURE"), POLICY, [], job_session_ok=False)
    assert ind["I4_signature"] == 1 and ind["I5_outside_tree"] == 1


def test_r2_threshold():
    p = proc(name="python3", exe="/tmp/other-binary", remote_addrs=["203.0.113.5:4000"])
    v = evaluate(p, {"J1"}, POLICY)
    assert v.rule == Rule.R2_BEHAVIOR and v.score == 2.0
    single = evaluate(proc(remote_addrs=["203.0.113.5:4000"]), {"J1"}, POLICY)
    assert not single.violation and single.score == 1.0


def test_weights_from_policy():
    pol = Policy.from_dict({"weights": {"I2_egress": 3.0}, "threshold": 2.0, "allowed_egress": []})
    v = evaluate(proc(remote_addrs=["203.0.113.5:4000"]), {"J1"}, pol)
    assert v.rule == Rule.R2_BEHAVIOR and v.score == 3.0


def test_job_sessions():
    procs = [proc(pid=10, sid=10), proc(pid=11, sid=10), proc(pid=12, sid=12, job_marker="J2")]
    assert job_sessions(procs) == {"J1": {10}, "J2": {12}}
