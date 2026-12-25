"""One benchmark measurement: a fresh Master + N local Worker Nodes, standard run first, then cluster run.
Mirrors `python -m master poc`, but also sends the program's input files (master.demo_programs.example_inputs).
Usage (from the repository root): python benchmark_inputs/bench_run.py benchmark_inputs/bench_config.toml <program> <workers>
<program> is a W1-W5 name from master/demo_programs.py (e.g. w3_log_scan.py) or a path to a .py file."""
import json, sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT))  # the repository root
from master.config import load_config
from master.core import MasterNode
from master.demo_programs import EXAMPLES, example_inputs

def main():
    cfg_path, prog, workers = sys.argv[1], sys.argv[2], int(sys.argv[3])
    if prog in EXAMPLES:
        name, src, inputs = prog, EXAMPLES[prog]["source"].encode(), example_inputs(prog)
    else:
        p = Path(prog); name, src, inputs = p.name, p.read_bytes(), {}
    cfg = load_config(cfg_path, {"master": {"import_poll_seconds": 0, "data_dir": tempfile.mkdtemp(prefix="bench-")},
                                 "cluster": {"port": 0, "local_workers": workers, "bind": "127.0.0.1"}})
    node = MasterNode(cfg); out = {"program": name, "workers": workers}
    def wait(r):
        while r.state in ("PENDING", "RUNNING"): time.sleep(0.05)
        return r
    try:
        node.start(); node.runs.sched.wait_for_workers(workers, 30)
        job = node.submit(name, src, via="poc", inputs=inputs)
        while job.state in ("RECEIVED", "QUEUED", "VALIDATING", "SCREENING"): time.sleep(0.05)
        out.update(security=job.security_verdict, analysis=job.eligibility_verdict, state=job.state)
        rep = node.get_report(job.id) or {}
        out["regions"] = [(r["line"], r["kind"], r["decision"], r.get("template"), r.get("split"), r.get("failed_check"))
                          for r in rep.get("eligibility", {}).get("regions", [])]
        if job.state == "READY":
            std = wait(node.runs.request(job.id, "standard", "basic", None))
            out["std_state"] = std.state
            if std.state == "COMPLETED":
                s = std.metrics["standard"]; out.update(t_seq=s["t_seq_ms"], prog_seq=s["wall_ms"])
                cl = wait(node.runs.request(job.id, "cluster", "basic", workers))
                out["cl_state"] = cl.state
                if cl.state == "COMPLETED":
                    c = cl.metrics["cluster"]
                    out.update(t_par=c["t_par_ms"], prog_par=c["wall_ms"], tasks=c["tasks"], retries=c["retries"],
                               speedup=cl.metrics["speedup"], prog_speedup=cl.metrics["program_speedup"],
                               check=cl.validation["status"], method=cl.validation["method"])
                else: out["error"] = str(cl.error)
            else: out["error"] = str(std.error)
    finally:
        node.stop()
    print("RESULT " + json.dumps(out))

if __name__ == "__main__":
    main()
