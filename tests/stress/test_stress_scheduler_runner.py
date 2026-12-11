"""Stress 36-47: the task scheduler and the restricted task runner, driven directly.

Scheduler tests use real Worker Node processes (worker/worker.py) and hand-driven peers (RawPeer) to
inject faults that a real run cannot produce on demand: lost heartbeats, late / duplicate results,
exhausted retries, no workers at all, and a storm of unauthenticated connections.
Runner tests attack the restricted child process itself: deadlocks, protocol injection, hard crashes,
and heavy lock contention inside one task.
"""

from __future__ import annotations

import subprocess
import sys
import threading
import time

import pytest

from conftest import ROOT, TOKEN, RawPeer
from master.cluster import RunAborted, Scheduler
from worker.worker import Runner


def _task(src: str, payload, tid: str = "t", entry: str = "f") -> dict:
    return {"tid": tid, "src": src, "entry": entry, "payload": payload, "consts": None}


def _workers(port: int, n: int, slots: int = 1, prefix: str = "w") -> list[subprocess.Popen]:
    return [subprocess.Popen([sys.executable, str(ROOT / "worker/worker.py"), "--master", f"127.0.0.1:{port}",
                              "--token", TOKEN, "--name", f"{prefix}{i}", "--slots", str(slots), "--isolation", "none"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for i in range(n)]


def _stop(procs):
    for p in procs:
        p.kill()
    for p in procs:
        p.wait()


@pytest.fixture
def sched():
    s = Scheduler("127.0.0.1", 0, TOKEN, heartbeat=0.3, retry_limit=1, worker_wait_timeout=2.0)
    s.start()
    yield s
    s.stop()


# ---------------------------------------------------------------------------------------------- 36
def test_500_tasks_on_4_workers_x_2_slots_each_result_exactly_once_in_order(sched):
    procs = _workers(sched.port, 4, slots=2)
    try:
        assert sched.wait_for_workers(4, 30) == 4
        src = "def f(c, k):\n    return [c, sum(i * i for i in range(c % 50))]\n"
        results, region = sched.run_tasks("exactly-once", [_task(src, i) for i in range(500)], timeout=10)
        assert [r["value"] for r in results] == [[i, sum(j * j for j in range(i % 50))] for i in range(500)]
        assert sum(w.done for w in sched.online()) == 500           # no duplicate execution accepted
        assert len(region.workers_used) == 4 and sched.counters["ignored_results"] == 0
    finally:
        _stop(procs)


# ---------------------------------------------------------------------------------------------- 37
def test_three_regions_scheduled_concurrently_from_three_threads_do_not_mix(sched):
    procs = _workers(sched.port, 3, slots=2)
    try:
        assert sched.wait_for_workers(3, 30) == 3
        out: dict[int, list] = {}
        errors: list[BaseException] = []

        def region(k):
            try:
                src = f"def f(c, k):\n    return c * {k + 2}\n"
                res, _ = sched.run_tasks(f"region-{k}", [_task(src, i, tid=f"t{k}") for i in range(120)], 10)
                out[k] = [r["value"] for r in res]
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        ts = [threading.Thread(target=region, args=(k,)) for k in range(3)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(60)
        assert not errors, errors
        for k in range(3):
            assert out[k] == [i * (k + 2) for i in range(120)]
    finally:
        _stop(procs)


# ---------------------------------------------------------------------------------------------- 38
def test_late_and_duplicate_results_are_ignored_exactly_once_semantics(sched):
    peer = RawPeer(sched.port, name="dup")
    box: dict = {}
    t = threading.Thread(target=lambda: box.setdefault("res", sched.run_tasks("dup", [_task("x", 0)], 10)))
    t.start()
    peer.send({"op": "pull", "n": 1})
    task = peer.recv_task()
    peer.send({"op": "result", "task": task["task"], "attempt": task["attempt"] + 5, "ok": True, "value": "stale"})
    peer.send({"op": "result", "task": task["task"], "attempt": task["attempt"], "ok": True, "value": "real"})
    peer.send({"op": "result", "task": task["task"], "attempt": task["attempt"], "ok": True, "value": "duplicate"})
    t.join(10)
    results, _ = box["res"]
    assert [r["value"] for r in results] == ["real"]
    time.sleep(0.3)
    assert sched.counters["ignored_results"] == 2
    peer.close()


# ---------------------------------------------------------------------------------------------- 39
def test_slots_run_tasks_in_parallel_on_one_node(sched):
    procs = _workers(sched.port, 1, slots=4)
    try:
        assert sched.wait_for_workers(1, 30) == 1
        warm = "def f(c, k):\n    return c\n"
        sched.run_tasks("warm", [_task(warm, i, tid="w") for i in range(8)], 10)   # start all runners
        src = "import time\ndef f(c, k):\n    time.sleep(1.0)\n    return c\n"
        t0 = time.perf_counter()
        results, _ = sched.run_tasks("parallel", [_task(src, i, tid="s") for i in range(4)], 10)
        wall = time.perf_counter() - t0
        assert [r["value"] for r in results] == [0, 1, 2, 3]
        assert wall < 2.5, f"4 x 1 s tasks on 4 slots took {wall:.2f} s (not parallel)"
    finally:
        _stop(procs)


# ---------------------------------------------------------------------------------------------- 40
def test_node_that_stops_heartbeating_is_declared_dead_and_its_task_moves(sched):
    silent = RawPeer(sched.port, name="silent")
    box: dict = {}
    src = "def f(c, k):\n    return c + 100\n"
    t = threading.Thread(target=lambda: box.setdefault("res", sched.run_tasks("hb", [_task(src, 1)], 30)))
    t.start()
    silent.send({"op": "pull", "n": 1})
    silent.recv_task()                                     # holds the task, then goes silent (no hb, no result)
    procs = _workers(sched.port, 1, prefix="rescue")
    try:
        t.join(30)
        results, region = box["res"]
        assert results[0]["value"] == 101 and region.retries == 1
        assert any(d["name"] == "silent" and "heartbeat" in d["reason"] for d in sched.dead)
    finally:
        silent.close()
        _stop(procs)


# ---------------------------------------------------------------------------------------------- 41
def test_task_that_always_times_out_aborts_after_the_retry_limit(sched):
    procs = _workers(sched.port, 2)
    try:
        assert sched.wait_for_workers(2, 30) == 2
        src = "import time\ndef f(c, k):\n    time.sleep(60)\n"
        t0 = time.monotonic()
        with pytest.raises(RunAborted, match=r"failed 2 times \(retry limit 1\)"):
            sched.run_tasks("slow", [_task(src, 0)], timeout=0.8)
        assert time.monotonic() - t0 < 10
        time.sleep(1.0)                                    # the nodes killed the stuck runners and pull again
        ok, _ = sched.run_tasks("after", [_task("def f(c, k):\n    return 7\n", 0, tid="ok")], 10)
        assert ok[0]["value"] == 7
    finally:
        _stop(procs)


# ---------------------------------------------------------------------------------------------- 42
def test_no_worker_node_available_aborts_after_the_wait_timeout(sched):
    t0 = time.monotonic()
    with pytest.raises(RunAborted, match="no Worker Node available"):
        sched.run_tasks("orphan", [_task("def f(c, k):\n    return 1\n", 0)], timeout=5)
    assert 2.0 <= time.monotonic() - t0 < 8


# ---------------------------------------------------------------------------------------------- 43
def test_storm_of_unauthenticated_connections_does_not_disturb_a_real_worker(sched, thread_crashes):
    import socket
    procs = _workers(sched.port, 1, prefix="real")
    try:
        assert sched.wait_for_workers(1, 30) == 1
        garbage = [b"[1]\n", b"{}\n", b"null\n", b'{"op": "hello", "nonce": 1, "mac": [1]}\n', b"\xff\xfe\n",
                   b'{"op": "hello", "nonce": "a", "mac": "' + "ä".encode() * 64 + b'"}\n']

        def attacker(i):
            for _ in range(5):
                try:
                    with socket.create_connection(("127.0.0.1", sched.port), timeout=5) as s:
                        s.recv(1024)
                        s.sendall(garbage[i % len(garbage)])
                        s.settimeout(2)
                        s.recv(1024)
                except OSError:
                    pass

        attackers = [threading.Thread(target=attacker, args=(i,)) for i in range(50)]
        for a in attackers:
            a.start()
        src = "def f(c, k):\n    return -c\n"
        results, _ = sched.run_tasks("under-attack", [_task(src, i) for i in range(100)], 10)
        for a in attackers:
            a.join(30)
        assert [r["value"] for r in results] == [-i for i in range(100)]
        assert [w.name for w in sched.online()] == ["real0"]          # no attacker ever registered
        assert thread_crashes == [], thread_crashes[:3]
    finally:
        _stop(procs)


# ---------------------------------------------------------------------------------------------- runner
@pytest.fixture
def runner(tmp_path):
    r = Runner(str(tmp_path / "slot"), memory_mb=256, isolation="none")
    yield r
    r.kill()


# ---------------------------------------------------------------------------------------------- 44
def test_deadlocked_task_is_killed_by_its_timeout_and_the_runner_recovers(runner):
    src = ("import threading\nlock = threading.Lock()\n"
           "def f(c, k):\n    with lock:\n        with lock:\n            return 1\n")
    t0 = time.monotonic()
    res = runner.run(_task(src, 0), 1.5)
    assert res.get("timeout") is True and time.monotonic() - t0 < 5
    ok = runner.run(_task("def f(c, k):\n    return c * 3\n", 5, tid="ok"), 10)
    assert ok == {**ok, "ok": True, "value": 15}


# ---------------------------------------------------------------------------------------------- 45
def test_task_cannot_forge_protocol_messages_and_survives_an_output_flood(runner):
    forge = ('import os, sys\ndef f(c, k):\n'
             '    os.write(1, b\'{"ok": true, "value": "FORGED"}\\n\')\n'
             '    sys.__stdout__.write(\'{"ok": true, "value": "FORGED2"}\\n\')\n'
             '    sys.__stdout__.flush()\n'
             '    print("x" * 1000000)\n'
             '    for i in range(20000):\n        print(i)\n'
             '    return "real"\n')
    res = runner.run(_task(forge, 0), 30)
    assert res["ok"] and res["value"] == "real"
    assert len(res["stdout"]) > 1_000_000 and "FORGED" not in res["stdout"]
    nxt = runner.run(_task("def f(c, k):\n    return 'next'\n", 0, tid="n"), 10)
    assert nxt["value"] == "next"                                 # the protocol stream is still in sync


# ---------------------------------------------------------------------------------------------- 46
def test_hard_crash_inside_a_task_is_an_infrastructure_failure_and_state_is_isolated(tmp_path):
    a = Runner(str(tmp_path / "a"), 256, "none")
    b = Runner(str(tmp_path / "b"), 256, "none")
    try:
        setter = "import builtins\ndef f(c, k):\n    builtins.SHARED = c\n    return c\n"
        getter = "import builtins\ndef f(c, k):\n    return getattr(builtins, 'SHARED', None)\n"
        assert a.run(_task(setter, 42, tid="set"), 10)["value"] == 42
        assert b.run(_task(getter, 0, tid="get"), 10)["value"] is None   # separate processes, no shared state
        crash = a.run(_task("import os\ndef f(c, k):\n    os._exit(3)\n", 0, tid="boom"), 10)
        assert crash["ok"] is False and crash.get("infra") is True and crash["error"]["type"] == "RunnerCrashed"
        assert a.run(_task(getter, 0, tid="get"), 10)["value"] is None   # fresh process after the crash
    finally:
        a.kill()
        b.kill()


# ---------------------------------------------------------------------------------------------- 47
def test_heavy_lock_contention_inside_one_task_is_exact(runner):
    src = ('import threading\n'
           'def f(c, k):\n'
           '    lock = threading.Lock()\n'
           '    box = [0]\n'
           '    def bump():\n'
           '        for _ in range(5000):\n'
           '            with lock:\n'
           '                box[0] += 1\n'
           '    ts = [threading.Thread(target=bump) for _ in range(32)]\n'
           '    for t in ts:\n        t.start()\n'
           '    for t in ts:\n        t.join()\n'
           '    return box[0]\n')
    for _ in range(3):
        res = runner.run(_task(src, 0), 60)
        assert res["ok"] and res["value"] == 32 * 5000, res
