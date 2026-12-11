"""Stress 26-35: failures, retries, timeouts, cancellation and contention on a live Master Node.

The Master runs with aggressive limits so failures surface quickly: 0.5 s heartbeats (Dead after
1.5 s), 3 s minimum task timeout, 15 s run timeout, 192 MB per task process, 2 retries per task.
"""

from __future__ import annotations

import os
import signal
import threading
import time

import pytest

import programs as P
from conftest import make_master, output_of, run, submit, wait_run
from master.demo_programs import EXAMPLES, example_inputs

FAULT_CLUSTER = {"heartbeat_interval": 0.5, "retry_limit": 2, "task_timeout_min": 3.0, "worker_wait_timeout": 10.0,
                 "run_timeout": 15.0, "task_memory_mb": 192}


@pytest.fixture(scope="module")
def node(tmp_path_factory):
    n = make_master(tmp_path_factory, "stress_faults", workers=4, ai="local", cluster=FAULT_CLUSTER)
    yield n
    n.stop()


@pytest.fixture(scope="module")
def primes(node):
    """poc_count_primes with its reference run cached, so a cluster run starts distributing at once."""
    job = submit(node, "poc_count_primes.py", EXAMPLES["poc_count_primes.py"]["source"],
                 example_inputs("poc_count_primes.py"))
    assert run(node, job, "standard").state == "COMPLETED"
    return job


def _kill_busy(node, how_many: int, timeout: float = 60) -> list[str]:
    """Once a task is in flight, SIGKILL ``how_many`` Worker Node agents, busy ones first."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        online = node.runs.sched.online()
        if any(w.inflight for w in online):
            victims = sorted(online, key=lambda w: not w.inflight)[:how_many]
            for w in victims:
                os.kill(int(w.info["pid"]), signal.SIGKILL)
            return [w.name for w in victims]
        time.sleep(0.005)
    raise AssertionError("no Worker Node became busy")


def _healthy_again(node):
    assert node.runs.sched.wait_for_workers(4, 30) >= 4, "local Worker Nodes were not restarted"
    job = submit(node, "after.py", P.small_sum(1))
    r = run(node, job, "cluster")
    assert r.state == "COMPLETED" and r.validation["status"] == "PASSED", r.error


# ---------------------------------------------------------------------------------------------- 26
def test_two_of_four_workers_killed_mid_run_tasks_are_retried_elsewhere(node, primes):
    r = node.runs.request(primes.id, "cluster", "detailed", None)
    killed = _kill_busy(node, 2)
    wait_run(r, 120)
    assert r.state == "COMPLETED", (killed, r.error)
    assert r.validation["status"] == "PASSED" and r.metrics["cluster"]["retries"] >= 1
    assert "216816" in output_of(r)
    _healthy_again(node)


# ---------------------------------------------------------------------------------------------- 27
def test_every_worker_killed_mid_run_the_run_recovers_on_restarted_nodes(node, primes):
    r = node.runs.request(primes.id, "cluster", "detailed", None)
    killed = _kill_busy(node, 4)
    assert len(killed) == 4
    wait_run(r, 120)
    assert r.state == "COMPLETED", r.error                       # restarted agents re-register, tasks re-queued
    assert r.validation["status"] == "PASSED" and r.metrics["cluster"]["retries"] >= 1
    _healthy_again(node)


# ---------------------------------------------------------------------------------------------- 28
def test_cancel_while_tasks_are_running_then_the_cluster_is_reusable(node, primes):
    r = node.runs.request(primes.id, "cluster", "detailed", None)
    deadline = time.time() + 60
    while not any(w.inflight for w in node.runs.sched.online()) and time.time() < deadline:
        time.sleep(0.005)
    node.runs.cancel(r.id)
    wait_run(r, 60)
    assert r.state == "CANCELLED", r.state
    time.sleep(0.5)
    assert all(not w.inflight for w in node.runs.sched.online())    # cancelled tasks were killed on the nodes
    _healthy_again(node)


# ---------------------------------------------------------------------------------------------- 29
def test_program_that_never_terminates_is_stopped_by_the_run_timeout(node):
    job = submit(node, "hangs.py", P.HANGS_FOREVER)
    assert job.state == "READY"
    t0 = time.time()
    r = run(node, job, "cluster", timeout=180)
    assert r.state == "FAILED", r.state
    # A timeout is an infrastructure failure (FR-5.3): retried on other nodes up to retry_limit times,
    # so a deterministic hang is stopped after (retry_limit + 1) x run_timeout, never left running.
    attempts = FAULT_CLUSTER["retry_limit"] + 1
    assert time.time() - t0 < attempts * FAULT_CLUSTER["run_timeout"] + 30
    assert r.error["category"] == "worker failure", r.error
    assert f"failed {attempts} times" in r.error["message"] and "timeout" in r.error["message"], r.error
    _healthy_again(node)


# ---------------------------------------------------------------------------------------------- 30
def test_one_failing_item_out_of_2000_fails_the_run_with_the_exact_line(node):
    job = submit(node, "fails_777.py", P.FAILS_AT_ITEM_777)
    r = run(node, job, "cluster")
    assert r.state == "FAILED" and r.error["category"] == "program error", r.error
    assert r.error["type"] == "ValueError" and "bad item 777" in r.error["message"]
    assert r.error["line"] == 6                                  # FR-5.4: original source line


# ---------------------------------------------------------------------------------------------- 31
def test_task_exceeding_the_memory_limit_fails_with_memory_error(node):
    job = submit(node, "memory_hog.py", P.MEMORY_HOG)
    r = run(node, job, "cluster", timeout=120)
    assert r.state == "FAILED", r.state
    assert r.error["type"] == "MemoryError", r.error
    _healthy_again(node)


# ---------------------------------------------------------------------------------------------- 32
def test_eight_runs_queued_at_once_execute_one_at_a_time_in_order(node):
    jobs = [submit(node, f"seed{k}.py", P.small_sum(k)) for k in range(8)]
    runs_ = [node.runs.request(j.id, "cluster", "basic", None) for j in jobs]
    for r in runs_:
        wait_run(r, 300)
    assert [r.state for r in runs_] == ["COMPLETED"] * 8, [r.error for r in runs_]
    assert all(r.validation["status"] == "PASSED" for r in runs_)
    finished = [r.finished_at for r in runs_]
    assert finished == sorted(finished)                         # FIFO, one run at a time
    for k, r in enumerate(runs_):
        expected = sum(i % 97 for i in range(k * 1000, k * 1000 + 50000))
        assert output_of(r).strip() == f"seed {k}: {expected}"


# ---------------------------------------------------------------------------------------------- 33
def test_first_match_region_terminates_early_and_stays_correct(node):
    job = submit(node, "w2_hash_search.py", EXAMPLES["w2_hash_search.py"]["source"],
                 example_inputs("w2_hash_search.py"))
    r = run(node, job, "cluster")
    assert r.state == "COMPLETED" and r.validation["status"] == "PASSED", (r.error, r.validation)
    stops = [g["early_stop"] for g in r.metrics["cluster"]["regions"] if g.get("early_stop")]
    assert stops and "match in task" in stops[0]


# ---------------------------------------------------------------------------------------------- 34
def test_speedup_sweep_over_one_to_four_nodes_validates_every_step(node):
    job = submit(node, "sweep_map.py", P.EXECUTOR_MAP)
    r = run(node, job, "sweep", workers=4, timeout=600)
    assert r.state == "COMPLETED", r.error
    assert [s["workers"] for s in r.sweep] == [1, 2, 3, 4]
    assert all(s["validation"] == "PASSED" and s["retries"] == 0 for s in r.sweep), r.sweep
    assert (r.out_dir / "speedup.svg").is_file()


# ---------------------------------------------------------------------------------------------- 35
def test_fifty_concurrent_mixed_submissions_from_ten_threads(node, thread_crashes):
    kinds = {
        "safe": (P.small_sum(2), ("READY", "SAFE", "ELIGIBLE")),
        "violation": (P.OS_FORK, ("REJECTED", "VIOLATION", None)),
        "malicious": (P.SUBPROCESS_IN_THREAD, ("BLOCKED", "MALICIOUS", None)),
        "not_eligible": (P.NOT_ELIGIBLE_SYNC["semaphore"], ("NOT_ELIGIBLE", "SAFE", "NOT_ELIGIBLE")),
        "syntax": ("def broken(:\n    pass\n", ("REJECTED", None, None)),
    }
    jobs: list[tuple[str, object]] = []
    lock = threading.Lock()

    def client(i):
        for j, (kind, (src, _)) in enumerate(kinds.items()):
            job = node.submit(f"c{i}_{j}_{kind}.py", src.encode(), inputs={})
            with lock:
                jobs.append((kind, job))

    threads = [threading.Thread(target=client, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(jobs) == 50
    deadline = time.time() + 300
    while any(j.state in ("RECEIVED", "QUEUED", "VALIDATING", "SCREENING") for _, j in jobs) and time.time() < deadline:
        time.sleep(0.1)
    for kind, job in jobs:
        state, sec, elig = kinds[kind][1]
        assert (job.state, job.security_verdict, job.eligibility_verdict) == (state, sec, elig), \
            (kind, job.filename, job.state, job.security_verdict, job.eligibility_verdict, job.error)
    assert thread_crashes == []
