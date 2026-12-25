#!/bin/bash
# Full sweep of Section 7.4 of the POC: 3 rounds x 9 workloads x 1-4 Worker Nodes,
# a fresh Master process per measurement. Run from anywhere:  ./benchmark_inputs/run_all.sh
# Output: benchmark_inputs/results.jsonl (one JSON line per measurement).
B="$(cd "$(dirname "$0")" && pwd)"; C="$(dirname "$B")"
cd "$C"
W="examples/poc_count_primes.py examples/merge_sort_cluster.py w4_sort.py w3_log_scan.py tests/dashboard_50_cases/file_tests/test_27_word_frequency.py w2_hash_search.py w5_threaded_hash.py $B/monte_carlo_15m.py w1_keyword_search.py"
ROUNDS="${ROUNDS:-1 2 3}"; WORKERS="${WORKERS:-1 2 3 4}"
for rep in $ROUNDS; do for p in $W; do for n in $WORKERS; do
  timeout 400 python3 "$B/bench_run.py" "$B/bench_config.toml" "$p" "$n" 2>/dev/null | grep '^RESULT' | sed "s/^RESULT /{\"rep\": $rep, \"r\": /; s/\$/}/"
done; done; done
