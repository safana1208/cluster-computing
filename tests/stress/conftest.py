"""Shared fixtures for the stress and concurrency tests (tests/stress/).

Every Master Node here is real: process-backend inspection sandboxes with the full screening
(SRS SAST policy + AST Master + AI models, unless a test says otherwise) and local Worker Node
agents connected over TCP. Each test module gets its own Master in a temporary folder.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import sys
import time
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("ASTMASTER_PATH", str(ROOT / "analyzer/vendor/ast_master"))

from analyzer.ai_engine.config import ARTIFACT_DIR  # noqa: E402  $ARTIFACT_DIR (Compose: /artifacts) or shared/artifacts

ACTIVE_JOB = ("RECEIVED", "QUEUED", "VALIDATING", "SCREENING")
ACTIVE_RUN = ("PENDING", "RUNNING")
TOKEN = "stress-cluster-token-0123456789"


def make_master(tmp_path_factory, name: str, *, workers: int = 4, ai: str = "local", pool: int = 3,
                cluster: dict[str, Any] | None = None, start_cluster: bool = True):
    from master.config import load_config
    from master.core import MasterNode
    cfg = load_config(None, {
        "master": {"data_dir": str(tmp_path_factory.mktemp(name)), "import_poll_seconds": 0},
        "sandbox": {"backend": "process", "pool_size": pool, "artifacts_dir": str(ARTIFACT_DIR)},
        "security": {"ai_mode": ai},
        "cluster": {"port": 0, "local_workers": workers if start_cluster else 0, **(cluster or {})},
    })
    node = MasterNode(cfg)
    node.start(cluster=start_cluster)
    if start_cluster and workers:
        assert node.runs.sched.wait_for_workers(workers, 60) >= workers, "local Worker Nodes did not connect"
    return node


def submit(node, name: str, source: str, inputs: dict[str, bytes] | None = None, timeout: float = 120):
    job = node.submit(name, source.encode(), inputs=inputs or {})
    deadline = time.time() + timeout
    while job.state in ACTIVE_JOB and time.time() < deadline:
        time.sleep(0.05)
    assert job.state not in ACTIVE_JOB, f"{name}: still {job.state} after {timeout}s"
    return job


def wait_run(run, timeout: float = 300):
    deadline = time.time() + timeout
    while run.state in ACTIVE_RUN and time.time() < deadline:
        time.sleep(0.05)
    assert run.state not in ACTIVE_RUN, f"run still {run.state} ({run.phase}) after {timeout}s"
    return run


def run(node, job, mode: str = "cluster", workers: int | None = None, timeout: float = 300):
    return wait_run(node.runs.request(job.id, mode, "detailed", workers), timeout)


def output_of(run_) -> str:
    return (run_.out_dir / "result.txt").read_text(encoding="utf-8")


# ----------------------------------------------------------------------------- raw cluster peer
class RawPeer:
    """A hand-driven Worker Node connection: authenticates like worker.py, then does exactly what a test says."""

    def __init__(self, port: int, token: str = TOKEN, name: str = "raw", slots: int = 1) -> None:
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.reader = self.sock.makefile("r", encoding="utf-8")
        nonce_m = json.loads(self.reader.readline())["nonce"]
        nonce_w = os.urandom(8).hex()
        mac = hmac.new(token.encode(), (nonce_m + nonce_w).encode(), hashlib.sha256).hexdigest()
        self.send({"op": "hello", "nonce": nonce_w, "mac": mac, "name": name, "slots": slots, "pid": 0})
        self.welcome = json.loads(self.reader.readline())

    def send(self, msg: dict[str, Any]) -> None:
        self.sock.sendall((json.dumps(msg) + "\n").encode())

    def recv(self, timeout: float = 10) -> dict[str, Any]:
        self.sock.settimeout(timeout)
        return json.loads(self.reader.readline())

    def recv_task(self, timeout: float = 10) -> dict[str, Any]:
        while True:
            msg = self.recv(timeout)
            if msg.get("op") == "task":
                return msg

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


@pytest.fixture
def thread_crashes():
    """Collect exceptions that escape any thread (a crashed connection or pipeline thread is a bug)."""
    import threading
    crashed: list[BaseException] = []
    old = threading.excepthook
    threading.excepthook = lambda args: crashed.append(args.exc_value)
    yield crashed
    threading.excepthook = old
