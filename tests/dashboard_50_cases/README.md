# Dashboard workloads: 50 concurrency test cases

Programs to **upload to the Master dashboard** (http://127.0.0.1:8080) to try the two upload structures,
the two execution modes and the Standard vs. Distributed comparison. They are workloads for the cluster,
not pytest tests: `tests/pytest.ini` excludes this folder (`norecursedirs`), because some cases fork or
start a shell on purpose to exercise the security screening.

Each file states its expected outcome on an `expect:` line: the dashboard verdict, then the result.

```
dashboard_50_cases/
├── folder_tests/                    25 cases, each in its own folder (upload with "One project per subfolder")
│   ├── case_01_mutex_counter/test.py
│   ├── …
│   ├── case_08_queue_pipeline/test.py + words.txt        (the test opens words.txt from its own folder)
│   ├── …
│   ├── case_22_readers_writers/test.py + settings.json   (the test opens settings.json from its own folder)
│   └── case_25_threads_and_processes/test.py
└── file_tests/                      25 standalone .py files (upload with "Independent programs")
    ├── test_26_prime_count_loop.py
    └── … test_50_shell_from_thread.py
```

## How to use them

1. Start the Master: `python -m master serve --backend process` (or `docker compose up -d`), open http://127.0.0.1:8080.
2. **Single file:** choose any `.py` file under *Single file* → *Upload & screen*.
3. **Folder of standalone files:** choose `file_tests/` under *Folder*; the dashboard suggests *Independent programs*.
4. **Folder of folders:** choose `folder_tests/`; the dashboard suggests *One project per subfolder* (each
   `case_NN_*` folder is one project with its own data files).
5. Or choose `dashboard_50_cases/` itself: both structures at once (50 programs, *Independent programs*).
6. In *Uploads*, press **Standard (sequential)**, **Distributed (parallel)** or **Run both & compare**, then
   click a program for its per-test results, output and run log.

## folder_tests: 25 unittest suites (verdict TEST_SUITE, all expected to pass)

Each `test.py` is a `unittest` module. Standard mode runs all its test methods one after another in one
process; Distributed mode runs every test method as its own task on the Worker Nodes. A whole test method
runs inside one task, so locks, semaphores, barriers, conditions, queues and child processes inside a test
keep their real semantics.

| Case | What it checks |
|---|---|
| 01 mutex_counter | threads increment a shared counter under `Lock`; exact totals; lock released after an exception |
| 02 rlock_reentrant | `RLock` re-entered by nested and recursive calls; only the owner may release |
| 03 semaphore_limit | `Semaphore(N)`: never more than N threads inside; acquire timeout when exhausted |
| 04 bounded_semaphore | `BoundedSemaphore` over-release raises; pool pattern stays within its size |
| 05 condition_producer_consumer | bounded buffer on a `Condition`; no item lost or duplicated |
| 06 event_signaling | `Event` start signal releases all threads at once; `wait()` timeout |
| 07 barrier_phases | `Barrier`: phases never interleave; a broken barrier is reported |
| 08 queue_pipeline | `queue.Queue` 3-stage pipeline fed from `words.txt` in the same folder |
| 09 threadpool_hashing | `ThreadPoolExecutor.map` keeps order; chunk size does not change results |
| 10 futures_exceptions | exceptions propagate through `Future.result()`; other tasks still finish |
| 11 deadlock_avoidance | global lock ordering prevents deadlock in opposite transfers; money is conserved |
| 12 lock_timeouts | timed and non-blocking `acquire` under contention |
| 13 thread_local_state | `threading.local` isolates per-thread state |
| 14 race_condition_guard | read-modify-write with forced yields: exact with a lock, never more than the total without |
| 15 multiprocessing_pool | `multiprocessing.Pool` map / starmap / apply_async equal the sequential result |
| 16 process_queue_ipc | producer and consumer **processes** over `multiprocessing.Queue`; `JoinableQueue` |
| 17 shared_value_lock | shared `Value` / `Array` between processes guarded by a process `Lock` |
| 18 pipe_duplex | request/response with a child process over a duplex `Pipe` |
| 19 process_crash_recovery | child exit codes, uncaught exceptions, `terminate()`, a failing pool task |
| 20 process_pool_executor | `ProcessPoolExecutor` results, `result(timeout=…)`, cancelling queued futures |
| 21 dining_philosophers | ordered fork acquisition: no deadlock, everyone eats |
| 22 readers_writers | readers-writers lock on a `Condition`; parameters from `settings.json` in the same folder |
| 23 timer_cancellation | `threading.Timer` fires once; a cancelled timer never fires |
| 24 ticket_lock_fairness | ticket lock serves threads strictly in arrival order (no starvation) |
| 25 threads_and_processes | a thread-pool stage feeding a process-pool stage; threads inside a child process |

## file_tests: 25 standalone programs (mixed outcomes on purpose)

| File | Expected dashboard result |
|---|---|
| test_26 … test_39 | **Passed** — distributable patterns: sum, keyed counter, first match (early stop), two-phase sort, thread group + `Lock` / `RLock`, `ThreadPoolExecutor.map` / `submit`, 64-thread fan-out, float reduction, list / set collect, an unsynchronized counter rebuilt race-free |
| test_40_mixed_regions | **Passed** — partially eligible: one parallel loop, one loop kept sequential (carried dependency) |
| test_41 … test_45 | **Not runnable** — semaphore, barrier, condition hand-off, `multiprocessing.Pool` in a plain script, nested locks: threads or processes that interact while running cannot be split into tasks, so they are not executed (SRS FR-3.10). Cases 03, 05, 07, 15 show the same constructs running inside test suites. |
| test_46, test_47 | **Passed** — standalone unittest suites (mutex, semaphores) |
| test_48_program_error_at_item | **Failed** — `ValueError` at line 11; reported with the exact line, not retried |
| test_49_fork_violation | **Rejected** — `os.fork` is an unsafe operation; nothing runs |
| test_50_shell_from_thread | **Blocked** — a shell started from a thread is screened as malicious, deleted, never executed |
