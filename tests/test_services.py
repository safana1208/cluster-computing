"""Service tests: AST detection node, AI engine node (trained models) and the security dashboard.

* Inside Docker Compose they test the running services: AST_SERVICE_URL, AI_ENGINE_URL and DASHBOARD_URL
  are set by shared/docker-compose.yml, and EXPECT_ASTMASTER=1 requires the AST Master backend.
* Locally (variables not set) the AST and AI services are started in-process with the committed models in
  shared/artifacts, so a model / scikit-learn version mismatch fails here instead of at screening time.
  The dashboard test needs a running dashboard and is skipped locally.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("ASTMASTER_PATH", str(ROOT / "analyzer/vendor/ast_master"))
pytest.importorskip("sklearn")

from analyzer.ai_engine.config import ARTIFACT_DIR, SAMPLES_DIR  # noqa: E402
from analyzer.ai_engine.data.loader import load_package_dir  # noqa: E402


def _http(method: str, url: str, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


@pytest.fixture(scope="module")
def ast_url():
    if url := os.environ.get("AST_SERVICE_URL"):
        yield url.rstrip("/")
        return
    from analyzer.server import start_background_server
    server, url = start_background_server()
    yield url
    server.shutdown()


@pytest.fixture(scope="module")
def ai_url(ast_url):
    if url := os.environ.get("AI_ENGINE_URL"):
        yield url.rstrip("/")
        return
    from analyzer.ai_engine.server import start_background_server
    server, url = start_background_server(ARTIFACT_DIR, ast_url)
    yield url
    server.shutdown()


def test_ast_detection_service(ast_url):
    code, health = _http("GET", f"{ast_url}/health")
    assert code == 200 and health["status"] == "ok"
    if os.environ.get("EXPECT_ASTMASTER") == "1":
        assert health["backend"]["available"], health["backend"]
    code, result = _http("POST", f"{ast_url}/analyze", {"name": "p", "files": {"setup.py": "import os\nos.system('id')\n"}})
    assert code == 200 and result["features"]
    assert _http("POST", f"{ast_url}/analyze", {"files": {}})[0] == 400


def test_ai_engine_loads_the_models_and_scores_the_samples(ai_url):
    code, health = _http("GET", f"{ai_url}/health")
    assert code == 200 and health["model"]["loaded"], health
    packages = [load_package_dir(d) for d in sorted(SAMPLES_DIR.iterdir()) if d.is_dir()]
    code, body = _http("POST", f"{ai_url}/assess", {"packages": packages})
    assert code == 200, body
    by_name = {r["package_name"]: r for r in body["reports"]}
    assert not by_name["tinyjson"]["flagged"]                              # benign_pkg
    assert by_name["colorlogx"]["flagged"]                                 # malicious_backdoor
    assert by_name["colorlogx"]["severity"] in ("HIGH", "CRITICAL")
    assert by_name["reqeusts"]["flagged"]                                  # typosquat
    assert _http("POST", f"{ai_url}/assess", {"packages": "x"})[0] == 400


def test_security_dashboard(ast_url, ai_url):
    url = os.environ.get("DASHBOARD_URL", "").rstrip("/")
    if not url:
        pytest.skip("DASHBOARD_URL not set (runs inside Docker Compose)")
    code, health = _http("GET", f"{url}/api/health")
    assert code == 200
    assert health["ast_detection"]["reachable"] and health["ai_engine"]["reachable"], health
    token = os.environ.get("SCS_EVENT_TOKEN", "")
    if token:  # telemetry needs the shared token
        event = {"events": [{"type": "tests.ping"}]}
        assert _http("POST", f"{url}/api/events", event)[0] == 401
        assert _http("POST", f"{url}/api/events", event, {"X-SCS-Token": token}) == (200, {"accepted": 1})
