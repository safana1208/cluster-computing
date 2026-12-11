"""Uploads on the dashboard: one .py file or a folder, grouped into programs, run and compared as a whole.

* ``group_upload`` turns the files of one upload into programs and their input files. A folder can be
  - ``folder``    one project: every .py is a program, and every file (other .py too) is an input of each
                  program, so they may import each other; one malicious file blocks the whole folder;
  - ``subfolder`` one project per directory: e.g. ``case_01_mutex/test.py`` + its data files. Programs only
                  see the files of their own directory (re-rooted, so ``open("data.txt")`` works), and a
                  malicious file blocks only its own directory;
  - ``file``      every .py is an independent program; it sees the non-.py files of its directory only.
* ``plain_status`` explains a program's state in plain words (the raw state stays available).
* ``summarize`` aggregates an upload: counts per outcome and the Standard vs. Distributed comparison.
"""

from __future__ import annotations

import posixpath
from typing import Any

GROUPINGS = ("folder", "subfolder", "file")

OUTCOMES = ("passed", "failed", "blocked", "rejected", "not_runnable", "error", "running", "queued", "ready")


# --------------------------------------------------------------------------- grouping
def _dir(path: str) -> str:
    return posixpath.dirname(path)


def _within(path: str, directory: str) -> str | None:
    """``path`` relative to ``directory`` if it lies inside it, else None ('' = the upload root)."""
    if directory == "":
        return path
    return path[len(directory) + 1:] if path.startswith(directory + "/") else None


def group_upload(programs: list[tuple[str, str]], inputs: dict[str, bytes], grouping: str) -> list[dict[str, Any]]:
    """Programs of one upload with the input files each one sees and the folder group it belongs to.

    Returns ``[{"path", "name", "source", "inputs", "group"}]`` where ``name`` is the file name the program
    runs as (relative to its group directory) and ``group`` is the key that shares a security verdict.
    """
    if grouping not in GROUPINGS:
        raise ValueError(f"grouping must be one of {', '.join(GROUPINGS)}")
    out: list[dict[str, Any]] = []
    if grouping == "folder":
        for path, source in programs:
            extra = {p: s.encode("utf-8") for p, s in programs if p != path}
            out.append({"path": path, "name": path, "source": source, "inputs": {**inputs, **extra}, "group": ""})
        return out
    for path, source in programs:
        directory = _dir(path)
        seen: dict[str, bytes] = {}
        for p, data in inputs.items():
            rel = _within(p, directory)
            if rel is not None:
                seen[rel] = data
        if grouping == "subfolder":
            for p, s in programs:
                rel = _within(p, directory)
                if p != path and rel is not None:
                    seen[rel] = s.encode("utf-8")
        out.append({"path": path, "name": posixpath.basename(path), "source": source, "inputs": seen,
                    "group": directory if grouping == "subfolder" else path})
    return out


def suggest_grouping(paths: list[str]) -> str:
    """What the dashboard pre-selects from the paths alone: each .py in its own directory -> one project per
    subfolder; otherwise independent programs, so one bad file cannot block unrelated ones. (The browser switches
    to ``folder`` when it sees files importing each other.)"""
    py = [p for p in paths if p.lower().endswith(".py")]
    dirs = [_dir(p) for p in py]
    if len(py) <= 1:
        return "folder"
    if all(dirs) and len(set(dirs)) == len(py):
        return "subfolder"
    return "file"


# --------------------------------------------------------------------------- plain language
def _tests(metrics: dict[str, Any]) -> list[dict[str, Any]]:
    return ((metrics.get("cluster") or {}).get("tests") or (metrics.get("standard") or {}).get("tests") or [])


def _not_runnable_reason(job: dict[str, Any], report: dict[str, Any] | None) -> str:
    checks = ((report or {}).get("eligibility") or {}).get("program_checks") or []
    failed = [c["detail"] for c in checks if c.get("status") == "fail"]
    if failed:
        return failed[0].split(";")[0][:160]
    return "no part of the program can be split into independent tasks"


def plain_status(job: dict[str, Any], runs: list[dict[str, Any]], report: dict[str, Any] | None = None
                 ) -> dict[str, str]:
    """``{"outcome", "label", "detail"}`` in plain words; ``runs`` = this program's runs, newest first."""
    state, disp = job.get("state"), job.get("disposition")

    def res(outcome: str, label: str, detail: str = "") -> dict[str, str]:
        return {"outcome": outcome, "label": label, "detail": detail}

    if state in ("RECEIVED", "QUEUED"):
        return res("queued", "Uploaded — waiting for checks")
    if state == "VALIDATING":
        return res("queued", "Checking Python syntax")
    if state == "SCREENING":
        return res("queued", "Security & AI screening")
    if state == "BLOCKED":
        return res("blocked", "Blocked — malicious code",
                   job.get("error") or "the file was deleted and never executed")
    if state == "REJECTED" and disp == "SECURITY_VIOLATION":
        return res("rejected", "Rejected — unsafe operation",
                   "uses an operation that is not allowed on the cluster; fix the listed lines and upload it again")
    if state == "REJECTED":
        return res("rejected", "Rejected — not valid Python", job.get("error") or "")
    if state == "ERROR":
        return res("error", "Error — screening could not finish", job.get("error") or "")
    if state == "NOT_ELIGIBLE":
        return res("not_runnable", "Not runnable on the cluster",
                   "not executed (SRS FR-3.10): " + _not_runnable_reason(job, report))
    if state != "READY":
        return res("error", f"Unknown state {state}")
    run = runs[0] if runs else None
    if run is None:
        return res("ready", "Ready to run", "screened as safe; choose Standard or Distributed")
    rs = run.get("state")
    if rs == "PENDING":
        return res("running", f"Waiting to run ({_mode(run)})")
    if rs == "RUNNING":
        return res("running", f"Running ({_mode(run)})", run.get("phase") or "")
    if rs == "CANCELLED":
        return res("error", "Cancelled", "the run was cancelled")
    if rs == "FAILED":
        err = run.get("error") or {}
        if err.get("category") == "program error":
            where = f" at line {err['line']}" if err.get("line") else ""
            return res("failed", f"Failed — {err.get('type', 'error')}{where}", str(err.get("message") or "")[:200])
        return res("error", f"Error — {err.get('category', 'run failed')}", str(err.get("message") or "")[:200])
    tests = _tests(run.get("metrics") or {})
    bad = [t for t in tests if t["status"] in ("FAIL", "ERROR")]
    if bad:
        return res("failed", f"Failed — {len(bad)} of {len(tests)} test(s) failed",
                   f"{bad[0]['name']}: {bad[0]['detail']}"[:200])
    val = run.get("validation") or {}
    if val and val.get("status") != "PASSED":
        return res("failed", "Failed — distributed output differs from the standard run", val.get("detail") or "")
    extra = f"{len(tests)} test(s) passed" if tests else ("output identical to the standard run" if val else "")
    return res("passed", f"Passed ({_mode(run)})", extra)


def _mode(run: dict[str, Any]) -> str:
    return {"standard": "Standard", "cluster": "Distributed", "sweep": "Speedup sweep"}.get(run.get("mode"), "?")


# --------------------------------------------------------------------------- comparison
def _latest(runs: list[dict[str, Any]], mode: str) -> dict[str, Any] | None:
    return next((r for r in runs if r.get("mode") == mode and r.get("state") == "COMPLETED"), None)


def measure(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """The newest completed Standard and Distributed measurements of one program (runs newest first)."""
    cl = _latest(runs, "cluster")
    std_run = _latest(runs, "standard")
    std = (cl or {}).get("metrics", {}).get("standard") or (std_run or {}).get("metrics", {}).get("standard")
    par = (cl or {}).get("metrics", {}).get("cluster")
    return {"standard": std, "distributed": par, "validation": (cl or {}).get("validation"),
            "speedup": (cl or {}).get("metrics", {}).get("speedup"),
            "program_speedup": (cl or {}).get("metrics", {}).get("program_speedup")}


def compare(measures: list[dict[str, Any]], online_workers: int) -> dict[str, Any]:
    """Side-by-side efficiency of Standard vs. Distributed over the programs measured in both modes."""
    both = [m for m in measures if m["standard"] and m["distributed"]]
    std_only = [m for m in measures if m["standard"] and not m["distributed"]]
    out: dict[str, Any] = {"programs_compared": len(both), "programs_standard_only": len(std_only)}
    std_measured = [m["standard"] for m in measures if m["standard"]]
    out["standard_total_ms"] = round(sum(s.get("wall_ms") or 0 for s in std_measured), 1) if std_measured else None
    if not both:
        out["verdict"] = None
        out["why"] = ("Run the upload in Distributed mode to compare it with the Standard run."
                      if std_only else "Run the upload to measure it.")
        return out
    t_seq = sum(m["standard"].get("t_seq_ms") or 0 for m in both)
    t_par = sum(m["distributed"].get("t_par_ms") or 0 for m in both)
    wall_seq = sum(m["standard"].get("wall_ms") or 0 for m in both)
    wall_par = sum(m["distributed"].get("wall_ms") or 0 for m in both)
    tasks = sum(m["distributed"].get("tasks") or 0 for m in both)
    retries = sum(m["distributed"].get("retries") or 0 for m in both)
    busy = sum(m["distributed"].get("busy_ms") or 0 for m in both)
    capacity = sum((m["distributed"].get("worker_count") or 0) * (m["distributed"].get("t_par_ms") or 0) for m in both)
    workers = sorted({w for m in both for w in m["distributed"].get("workers") or []})
    overhead = sum(m["distributed"].get("smoke_ms") or 0 for m in both)
    passed = sum(1 for m in both if (m["validation"] or {}).get("status") == "PASSED")
    speedup = t_seq / t_par if t_seq and t_par else None
    whole = wall_seq / wall_par if wall_seq and wall_par else None
    util = busy / capacity if capacity else None
    out.update({
        "standard": {"parallel_ms": round(t_seq, 1), "total_ms": round(wall_seq, 1), "workers": 1,
                     "tasks_per_s": round(tasks / (t_seq / 1000), 2) if t_seq else None},
        "distributed": {"parallel_ms": round(t_par, 1), "total_ms": round(wall_par, 1), "workers": len(workers),
                        "worker_names": workers, "tasks": tasks, "retries": retries,
                        "tasks_per_s": round(tasks / (t_par / 1000), 2) if t_par else None,
                        "utilization": round(util, 3) if util is not None else None,
                        "overhead_ms": round(overhead, 1)},
        "speedup": round(speedup, 3) if speedup else None,
        "program_speedup": round(whole, 3) if whole else None,
        "time_saved_ms": round(wall_seq - wall_par, 1),
        "outputs_identical": f"{passed} of {len(both)}",
        "online_workers": online_workers,
    })
    out["verdict"], out["why"] = _explain(speedup, whole, util, len(workers), tasks, t_par, overhead)
    return out


def _explain(speedup: float | None, whole: float | None, util: float | None, workers: int, tasks: int,
             t_par: float, overhead: float) -> tuple[str, str]:
    if not speedup:
        return "unknown", "no parallel work was measured"
    per_task = t_par / tasks if tasks else 0
    use = f"{util:.0%}" if util is not None else "unknown"
    if speedup >= 1.1:
        why = (f"Distributed was {speedup:.2f}× faster on the parallelizable work: {tasks} task(s) ran at the same "
               f"time on {workers} Worker Node(s) (worker utilization {use}).")
        if whole and whole < speedup * 0.75:
            why += (f" The whole program gained less ({whole:.2f}×) because its sequential parts, the smoke test "
                    f"({overhead:.0f} ms) and moving data to the workers do not shrink with more nodes.")
        return "distributed", why
    if speedup <= 0.9:
        return "standard", (f"Standard was faster ({1 / speedup:.2f}×): the tasks are too small (about "
                            f"{per_task:.0f} ms each) for the time spent sending them to Worker Nodes and "
                            f"collecting their results; parallelism pays off for longer-running work.")
    return "tie", (f"Both modes took about the same time ({speedup:.2f}×): the gain from {workers} Worker Node(s) "
                   "was used up by coordination overhead.")


def summarize(jobs: list[dict[str, Any]], runs_by_job: dict[str, list[dict[str, Any]]],
              reports: dict[str, dict[str, Any] | None], online_workers: int) -> dict[str, Any]:
    rows, counts, measures = [], {k: 0 for k in OUTCOMES}, []
    test_counts = {"passed": 0, "failed": 0, "total": 0}
    for job in jobs:
        runs = runs_by_job.get(job["id"], [])
        status = plain_status(job, runs, reports.get(job["id"]))
        counts[status["outcome"]] += 1
        m = measure(runs)
        measures.append(m)
        latest = runs[0] if runs else None
        tests = _tests((latest or {}).get("metrics") or {}) if latest and latest.get("state") == "COMPLETED" else []
        test_counts["total"] += len(tests)
        test_counts["passed"] += sum(1 for t in tests if t["status"] == "ok")
        test_counts["failed"] += sum(1 for t in tests if t["status"] in ("FAIL", "ERROR"))
        rows.append({"job": job, "status": status, "runs": len(runs),
                     "standard_ms": (m["standard"] or {}).get("wall_ms"),
                     "distributed_ms": (m["distributed"] or {}).get("wall_ms"),
                     "speedup": m["speedup"], "program_speedup": m["program_speedup"],
                     "validation": (m["validation"] or {}).get("status"),
                     "tests": tests, "latest_run": latest["id"] if latest else None})
    return {"programs": rows, "counts": counts, "tests": test_counts,
            "comparison": compare(measures, online_workers),
            "runnable": sum(1 for j in jobs if j["state"] == "READY")}
