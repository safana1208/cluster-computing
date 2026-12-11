"""Threads + processes together: thread-parallel I/O stage feeding a process-parallel CPU stage.

expect: TEST_SUITE passed
"""

import hashlib
import multiprocessing as mp
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor


def spin(seed, rounds):
    """CPU work, so every test takes measurable time (and the distributed run has something to win)."""
    h = str(seed).encode()
    for _ in range(rounds):
        h = hashlib.sha256(h).digest()
    return h


def cpu_stage(n):
    return spin(n, 2500).hex()[:6]


def gather(ids):
    collected, lock = [], threading.Lock()

    def fetch(i):                        # thread stage: "load" records
        record = (i, spin(i, 30).hex()[:4])
        with lock:
            collected.append(record)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(fetch, ids))
    return sorted(collected)


class ThreadsAndProcessesTest(unittest.TestCase):
    def test_thread_stage_then_process_stage(self):
        records = gather(range(60))
        with mp.Pool(3) as pool:
            digests = pool.map(cpu_stage, [i for i, _ in records])
        self.assertEqual(digests, [cpu_stage(i) for i in range(60)])

    def test_lock_inside_threads_of_a_child_process(self):
        q = mp.Queue()
        p = mp.Process(target=_child_counts, args=(q,))
        p.start()
        value = q.get(timeout=60)
        p.join(timeout=60)
        self.assertEqual(value, 8 * 500)

    def test_thread_stage_is_deterministic(self):
        spin(0, 80000)
        self.assertEqual(gather(range(40)), gather(range(40)))


def _child_counts(q):
    lock, box = threading.Lock(), {"n": 0}

    def work():
        for i in range(500):
            spin(i, 5)
            with lock:
                box["n"] += 1

    ts = [threading.Thread(target=work) for _ in range(8)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    q.put(box["n"])


if __name__ == "__main__":
    unittest.main()
