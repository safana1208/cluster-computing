"""Unit tests of the dashboard upload logic (master/uploads.py): grouping, plain-language status, comparison."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from master.uploads import compare, group_upload, plain_status, suggest_grouping  # noqa: E402

PROGRAMS = [("case_01/test.py", "A"), ("case_02/test.py", "B"), ("lib/x.py", "X"), ("lib/y.py", "Y"), ("top.py", "T")]
INPUTS = {"case_01/data.txt": b"1", "case_02/sub/cfg.json": b"2", "notes.txt": b"3"}


def test_folder_grouping_keeps_the_original_behaviour():
    items = {i["path"]: i for i in group_upload(PROGRAMS, INPUTS, "folder")}
    assert {i["group"] for i in items.values()} == {""}                       # one project, one verdict
    assert set(items["top.py"]["inputs"]) == {*INPUTS, "case_01/test.py", "case_02/test.py", "lib/x.py", "lib/y.py"}


def test_subfolder_grouping_rerooted_inputs_and_sibling_modules():
    items = {i["path"]: i for i in group_upload(PROGRAMS, INPUTS, "subfolder")}
    assert items["case_01/test.py"]["name"] == "test.py"
    assert items["case_01/test.py"]["inputs"] == {"data.txt": b"1"}            # open("data.txt") works
    assert items["case_02/test.py"]["inputs"] == {"sub/cfg.json": b"2"}
    assert items["lib/x.py"]["inputs"] == {"y.py": b"Y"}                       # same folder may import each other
    assert items["lib/x.py"]["group"] == items["lib/y.py"]["group"] == "lib"
    assert items["case_01/test.py"]["group"] != items["case_02/test.py"]["group"]


def test_file_grouping_isolates_every_program():
    items = {i["path"]: i for i in group_upload(PROGRAMS, INPUTS, "file")}
    assert items["lib/x.py"]["inputs"] == {}                                   # no sibling .py
    assert items["case_01/test.py"]["inputs"] == {"data.txt": b"1"}            # but its folder's data files
    assert len({i["group"] for i in items.values()}) == len(PROGRAMS)


def test_unknown_grouping_is_rejected():
    with pytest.raises(ValueError):
        group_upload(PROGRAMS, INPUTS, "everything")


@pytest.mark.parametrize("paths, expected", [
    (["a.py"], "folder"),
    (["c1/test.py", "c2/test.py", "c2/data.txt"], "subfolder"),
    (["t1.py", "t2.py"], "file"),
    (["c1/test.py", "c1/helper.py"], "file"),
])
def test_suggested_grouping(paths, expected):
    assert suggest_grouping(paths) == expected


def _job(state, **kw):
    return {"id": "j", "state": state, "disposition": kw.pop("disposition", None), "error": kw.pop("error", None), **kw}


@pytest.mark.parametrize("job, runs, outcome, label", [
    (_job("SCREENING"), [], "queued", "Security & AI screening"),
    (_job("BLOCKED", error="deleted"), [], "blocked", "Blocked — malicious code"),
    (_job("REJECTED", disposition="SECURITY_VIOLATION"), [], "rejected", "Rejected — unsafe operation"),
    (_job("REJECTED", disposition="REJECTED_INVALID"), [], "rejected", "Rejected — not valid Python"),
    (_job("NOT_ELIGIBLE"), [], "not_runnable", "Not runnable on the cluster"),
    (_job("READY"), [], "ready", "Ready to run"),
    (_job("READY"), [{"state": "RUNNING", "mode": "cluster"}], "running", "Running (Distributed)"),
    (_job("READY"), [{"state": "FAILED", "mode": "cluster", "error": {"category": "program error", "type": "ValueError",
                                                                       "line": 11, "message": "bad"}}],
     "failed", "Failed — ValueError at line 11"),
    (_job("READY"), [{"state": "COMPLETED", "mode": "cluster", "validation": {"status": "FAILED", "detail": "line 1"},
                      "metrics": {}}], "failed", "Failed — distributed output differs from the standard run"),
    (_job("READY"), [{"state": "COMPLETED", "mode": "standard", "metrics": {"standard": {"tests": [
        {"name": "T.a", "status": "ok", "detail": ""}, {"name": "T.b", "status": "FAIL", "detail": "x"}]}}}],
     "failed", "Failed — 1 of 2 test(s) failed"),
    (_job("READY"), [{"state": "COMPLETED", "mode": "cluster", "validation": {"status": "PASSED"}, "metrics": {}}],
     "passed", "Passed (Distributed)"),
])
def test_plain_status(job, runs, outcome, label):
    st = plain_status(job, runs)
    assert (st["outcome"], st["label"]) == (outcome, label)


def _m(t_seq, t_par, wall_s, wall_p, tasks=8, workers=4, busy=None):
    return {"standard": {"t_seq_ms": t_seq, "wall_ms": wall_s},
            "distributed": {"t_par_ms": t_par, "wall_ms": wall_p, "tasks": tasks, "retries": 0, "worker_count": workers,
                            "workers": [f"w{i}" for i in range(workers)], "busy_ms": busy if busy is not None else t_seq,
                            "smoke_ms": 5},
            "validation": {"status": "PASSED"}, "speedup": t_seq / t_par, "program_speedup": wall_s / wall_p}


def test_comparison_distributed_wins_with_metrics():
    c = compare([_m(800, 200, 900, 300), _m(400, 100, 450, 150)], online_workers=4)
    assert c["verdict"] == "distributed" and c["speedup"] == 4.0 and c["programs_compared"] == 2
    assert c["distributed"]["tasks_per_s"] == pytest.approx(53.33, abs=0.01)     # 16 tasks in 300 ms
    assert c["standard"]["tasks_per_s"] == pytest.approx(13.33, abs=0.01)        # 16 tasks in 1,200 ms
    assert c["distributed"]["utilization"] == pytest.approx(1200 / (4 * 300), 0.001)
    assert c["time_saved_ms"] == 900 and c["outputs_identical"] == "2 of 2"
    assert "4.00× faster" in c["why"]


def test_comparison_standard_wins_for_tiny_tasks():
    c = compare([_m(20, 60, 30, 90, tasks=16)], online_workers=4)
    assert c["verdict"] == "standard" and "too small" in c["why"]


def test_comparison_needs_both_modes():
    only_std = {"standard": {"t_seq_ms": 10, "wall_ms": 12}, "distributed": None, "validation": None}
    c = compare([only_std], online_workers=4)
    assert c["verdict"] is None and "Distributed mode" in c["why"] and c["standard_total_ms"] == 12
