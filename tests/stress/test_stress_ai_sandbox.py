"""Stress 48-50: AI screening under concurrent load, sandbox process crash recovery, event bus contention."""

from __future__ import annotations

import json
import os
import signal
import threading
import time
import urllib.request

import pytest

import programs as P
from conftest import ARTIFACT_DIR, ROOT, make_master
from master.core import EventBus


def _post(url: str, body: dict) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as resp:
        return resp.status, json.loads(resp.read())


# ---------------------------------------------------------------------------------------------- 48
def test_ai_engine_under_24_concurrent_requests_is_correct_and_deterministic():
    from analyzer.ai_engine.data.loader import load_package_dir
    from analyzer.ai_engine.server import start_background_server as ai_server
    from analyzer.server import start_background_server as ast_server
    ast, ast_url = ast_server()
    ai, ai_url = ai_server(ARTIFACT_DIR, ast_url)
    try:
        samples = [load_package_dir(d) for d in sorted((ROOT / "tests/samples").iterdir()) if d.is_dir()]
        threaded = {"name": "threaded-app", "files": {"app.py": P.THREADS_LOCK_LIST}, "metadata": {}}
        procs = {"name": "mp-app", "files": {"app.py": P.NOT_ELIGIBLE_PROCESS["multiprocessing_shared_value_lock"]},
                 "metadata": {}}
        batch = {"packages": samples + [threaded, procs]}
        out: list[dict] = []
        errors: list[BaseException] = []
        lock = threading.Lock()

        def client():
            try:
                code, body = _post(f"{ai_url}/assess", batch)
                with lock:
                    out.append({"code": code, "scores": {r["package_name"]: (r["risk_score"], r["severity"],
                                                                             r["flagged"]) for r in body["reports"]}})
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        ts = [threading.Thread(target=client) for _ in range(24)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(300)
        assert not errors, errors[:3]
        assert len(out) == 24 and all(o["code"] == 200 for o in out)
        first = out[0]["scores"]
        assert all(o["scores"] == first for o in out)                   # identical input -> identical scores
        assert first["colorlogx"][2] and first["reqeusts"][2]           # malicious + typosquat flagged
        assert not first["tinyjson"][2]                                 # benign passes
        assert not first["threaded-app"][2] and not first["mp-app"][2]  # concurrency alone is not malware
    finally:
        ai.shutdown()
        ast.shutdown()


# ---------------------------------------------------------------------------------------------- 49
def test_inspection_sandbox_killed_mid_stream_costs_no_job(tmp_path_factory, thread_crashes):
    node = make_master(tmp_path_factory, "stress_sandbox", ai="local", pool=3, start_cluster=False)
    try:
        sources = [("safe", P.THREADS_LOCK_LIST, "SAFE"), ("malicious", P.SUBPROCESS_IN_THREAD, "MALICIOUS"),
                   ("mp", P.NOT_ELIGIBLE_PROCESS["multiprocessing_pool"], "SAFE")]
        jobs = []
        for i in range(24):
            kind, src, verdict = sources[i % 3]
            jobs.append((verdict, node.submit(f"s{i}_{kind}.py", src.encode(), inputs={})))
            if i == 6:                                   # kill one inspection process while jobs are queued
                lanes = node.pool.status()["lanes"]
                victim = next(lane for lane in lanes if lane.get("client_pid"))
                os.kill(victim["client_pid"], signal.SIGKILL)
        deadline = time.time() + 300
        while any(j.state in ("RECEIVED", "QUEUED", "VALIDATING", "SCREENING") for _, j in jobs) \
                and time.time() < deadline:
            time.sleep(0.1)
        for verdict, job in jobs:
            assert job.state != "ERROR" and job.security_verdict == verdict, (job.filename, job.state, job.error)
        deadline = time.time() + 30
        while node.pool.replaced < 1 and time.time() < deadline:
            time.sleep(0.2)
        status = node.pool.status()
        assert status["replaced"] >= 1                     # the supervisor replaced the dead sandbox
        assert sum(1 for lane in status["lanes"] if lane.get("state") in ("idle", "busy")) == 3
        assert thread_crashes == []
    finally:
        node.stop()


# ---------------------------------------------------------------------------------------------- 50
def test_event_bus_under_16_publishers_with_subscriber_churn_loses_nothing():
    bus = EventBus(size=100)
    received: dict[str, int] = {"a": 0, "b": 0}
    counter_lock = threading.Lock()

    def make_sub(key):
        def sub(event):
            if event["kind"] == "stress":
                with counter_lock:
                    received[key] += 1
        return sub

    def broken(event):
        raise RuntimeError("subscriber bug")            # must never break publishing

    bus.subscribe(make_sub("a"))
    bus.subscribe(make_sub("b"))
    bus.subscribe(broken)
    stop = threading.Event()

    def churn():
        while not stop.is_set():
            fn = make_sub("churn")
            received.setdefault("churn", 0)
            bus.subscribe(fn)
            bus.unsubscribe(fn)

    errors: list[BaseException] = []

    def publisher(i):
        try:
            for j in range(500):
                bus.publish("stress", publisher=i, seq=j)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    churners = [threading.Thread(target=churn) for _ in range(4)]
    pubs = [threading.Thread(target=publisher, args=(i,)) for i in range(16)]
    for t in churners + pubs:
        t.start()
    for t in pubs:
        t.join(60)
    stop.set()
    for t in churners:
        t.join(10)
    assert not errors, errors[:3]
    assert received["a"] == received["b"] == 16 * 500
    assert len(bus.recent) == 100                        # bounded history (Raspberry Pi memory)
