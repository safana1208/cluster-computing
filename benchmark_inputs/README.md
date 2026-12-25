# Benchmark inputs (POC Section 7.4)

Measures the speedup of 9 workloads on 1 to 4 local Worker Nodes. Each measurement starts a new
Master process, runs the program sequentially first, then on the cluster, and checks that both
outputs are identical. The project code is not changed: `bench_run.py` uses the Master the same way
`python -m master poc` does, and also sends the input files of the W1-W5 reference workloads.

| File | Purpose |
|---|---|
| `bench_run.py` | One measurement: `python benchmark_inputs/bench_run.py benchmark_inputs/bench_config.toml <program> <workers>` |
| `run_all.sh` | The full sweep (3 rounds x 9 workloads x 1-4 workers = 108 runs), writes `results.jsonl` |
| `bench_config.toml` | Copy of `master/control_parameters.toml` with `backend = "process"`, `ai_mode = "off"`, `port = 0` |
| `monte_carlo_15m.py` | `tests/dashboard_50_cases/file_tests/test_36_monte_carlo_lcg.py` with 15,000,000 samples instead of 1,500,000 |
| `results.jsonl` | Raw results of the run of 25 December 2026 used in the POC document |

Workloads: `examples/poc_count_primes.py`, `examples/merge_sort_cluster.py`, W1 to W5 from
`master/demo_programs.py`, `test_27_word_frequency.py` and `monte_carlo_15m.py`.

```bash
./benchmark_inputs/run_all.sh > benchmark_inputs/results.jsonl            # full sweep, about 5 minutes
ROUNDS=1 WORKERS=2 ./benchmark_inputs/run_all.sh                           # quick check: 9 runs
```
