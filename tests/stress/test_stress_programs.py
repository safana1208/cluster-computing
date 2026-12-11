"""Stress 1-25: concurrent programs through the full Master pipeline (screening with AI on -> eligibility -> cluster).

* 1-6   supported thread patterns (locks, RLock, thread pools, 64-thread fan-out, float reduction) run
        on 4 Worker Nodes and must reproduce the sequential output exactly (FR-5.2).
* 7-16  thread synchronization the cluster cannot preserve (semaphores, barriers, conditions, events,
        manual acquire/release, multi-statement / nested locks, daemon, Thread subclass, missing join):
        NOT_ELIGIBLE, with the construct named, and never executed.
* 17-21 process / async concurrency (multiprocessing Pool, Process + Queue IPC, shared Value + Lock,
        ProcessPoolExecutor, asyncio): NOT_ELIGIBLE and never executed.
* 22    as_completed (timing-dependent): NOT_ELIGIBLE.
* 23    race guard: an unsynchronized shared counter is rebuilt as a sum of per-task partials, so the
        cluster yields the exact race-free total and matches the sequential run.
* 24-25 child processes: subprocess in a thread is blocked as malicious and purged; os.fork is a
        security violation; neither can be run.
"""

from __future__ import annotations

import pytest

import programs as P
from conftest import make_master, output_of, run, submit


@pytest.fixture(scope="module")
def node(tmp_path_factory):
    n = make_master(tmp_path_factory, "stress_programs", workers=4, ai="local")
    yield n
    n.stop()


GO_PROGRAMS = {
    "threads_lock_list": (P.THREADS_LOCK_LIST, "thread-group", 16),
    "executor_map": (P.EXECUTOR_MAP, "executor-map", None),
    "executor_submit": (P.EXECUTOR_SUBMIT, "executor-submit", 12),
    "rlock_accumulator": (P.RLOCK_ACCUMULATOR, "thread-group", 8),
    "float_reduction": (P.FLOAT_REDUCTION, "executor-map", None),
    "fanout_64_threads": (P.FANOUT_64, "thread-group", 64),
}


# ---------------------------------------------------------------------------------------------- 1-6
@pytest.mark.parametrize("name", list(GO_PROGRAMS))
def test_supported_thread_pattern_runs_distributed_and_matches_sequential(node, name):
    source, kind, tasks = GO_PROGRAMS[name]
    job = submit(node, f"{name}.py", source)
    assert job.security_verdict == "SAFE", job.error
    assert job.eligibility_verdict == "ELIGIBLE" and job.state == "READY", job.error
    before = {w.name: w.done for w in node.runs.sched.online()}
    r = run(node, job, "cluster")
    assert r.state == "COMPLETED", r.error
    assert r.validation["status"] == "PASSED", r.validation
    regions = r.metrics["cluster"]["regions"]
    assert [g["kind"] for g in regions] == [kind]
    if tasks is not None:
        assert regions[0]["tasks"] == tasks                      # one task per thread / submit()
    used = {w.name for w in node.runs.sched.online() if w.done > before.get(w.name, 0)}
    assert len(used) >= 2, f"only {used} pulled tasks"           # really distributed (pull model)
    assert r.metrics["cluster"]["retries"] == 0


# ---------------------------------------------------------------------------------------------- 7-16
SYNC_REASONS = {
    "semaphore": "threading.Semaphore",
    "barrier": "threading.Barrier",
    "condition": "threading.Condition",
    "event": "threading.Event",
    "explicit_acquire_release": "lock.acquire()",
    "lock_guards_two_statements": "a lock may only protect a single accumulator update",
    "nested_locks_deadlock_prone": "a lock may only protect a single accumulator update",
    "daemon_thread": "daemon threads are not supported",
    "thread_subclass": "Thread subclasses are not supported",
    "thread_without_join": "every thread must be joined",
}


def _assert_not_eligible(node, name, source, reason):
    job = submit(node, f"{name}.py", source)
    assert job.security_verdict == "SAFE", job.error
    assert job.eligibility_verdict == "NOT_ELIGIBLE" and job.state == "NOT_ELIGIBLE"
    checks = node.get_report(job.id)["eligibility"]["program_checks"]
    detail = " ".join(c["detail"] for c in checks if c["status"] == "fail")
    assert reason in detail, detail
    with pytest.raises(ValueError, match="not eligible"):
        node.runs.request(job.id, "standard", None, None)        # SRS 3.2 / FR-3.10: never executed
    assert not [r for r in node.runs.list_runs(job.id)]


@pytest.mark.parametrize("name", list(SYNC_REASONS))
def test_thread_synchronization_the_cluster_cannot_preserve_is_not_eligible(node, name):
    _assert_not_eligible(node, name, P.NOT_ELIGIBLE_SYNC[name], SYNC_REASONS[name])


# ---------------------------------------------------------------------------------------------- 17-21
PROCESS_REASONS = {
    "multiprocessing_pool": "process-based concurrency is not converted",
    "multiprocessing_process_queue_ipc": "process-based concurrency is not converted",
    "multiprocessing_shared_value_lock": "process-based concurrency is not converted",
    "process_pool_executor": "ProcessPoolExecutor",
    "asyncio_gather": "asynchronous concurrency is not converted",
}


@pytest.mark.parametrize("name", list(PROCESS_REASONS))
def test_process_and_async_concurrency_is_not_eligible_and_never_runs(node, name):
    _assert_not_eligible(node, name, P.NOT_ELIGIBLE_PROCESS[name], PROCESS_REASONS[name])


# ---------------------------------------------------------------------------------------------- 22
def test_as_completed_is_rejected_as_timing_dependent(node):
    _assert_not_eligible(node, "as_completed", P.AS_COMPLETED, "as_completed / callbacks depend on timing")


# ---------------------------------------------------------------------------------------------- 23
def test_unsynchronized_shared_counter_is_rebuilt_race_free(node):
    job = submit(node, "racy_counter.py", P.RACY_GLOBAL_COUNTER)
    assert job.eligibility_verdict == "ELIGIBLE", job.error
    region = node.get_report(job.id)["eligibility"]["regions"][0]
    assert region["decision"] == "GO" and region["kind"] == "thread-group"
    assert [a["kind"] for a in region["accumulators"]] == ["sum"]   # per-task partials, summed by the Master
    r = run(node, job, "cluster")
    assert r.state == "COMPLETED" and r.validation["status"] == "PASSED", (r.error, r.validation)
    assert output_of(r).strip() == str(8 * 20000)


# ---------------------------------------------------------------------------------------------- 24-25
def test_child_process_spawned_from_a_thread_is_blocked_and_purged(node):
    job = submit(node, "spawn_shell.py", P.SUBPROCESS_IN_THREAD)
    assert job.state == "BLOCKED" and job.security_verdict == "MALICIOUS"
    assert job.disposition == "DELETED" and not (node.dirs["runs"] / job.id).exists()
    with pytest.raises(ValueError, match="malicious"):
        node.runs.request(job.id, "standard", None, None)


def test_os_fork_is_a_security_violation_and_cannot_run(node):
    job = submit(node, "fork.py", P.OS_FORK)
    assert job.security_verdict == "VIOLATION" and job.state == "REJECTED"
    with pytest.raises(ValueError, match="security violation"):
        node.runs.request(job.id, "standard", None, None)
