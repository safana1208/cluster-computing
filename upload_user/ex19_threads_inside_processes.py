"""Threads inside processes: each child process runs its own thread group with a mutex.

A unittest program: Standard mode runs all tests in one process, Distributed mode runs
each test method as its own task on the Worker Nodes."""

import hashlib
import multiprocessing as mp
import threading
import unittest


def work(seed, rounds):
    """CPU work so each part takes measurable time."""
    h = str(seed).encode()
    for _ in range(rounds):
        h = hashlib.sha256(h).digest()
    return h.hex()


def process_with_threads(q, proc_id, n_threads, per_thread):
    lock, total = threading.Lock(), [0]

    def t_work(t):
        for i in range(per_thread):
            work(proc_id * 1000 + t * 100 + i, 3)
            with lock:
                total[0] += 1

    ts = [threading.Thread(target=t_work, args=(t,)) for t in range(n_threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    q.put((proc_id, total[0]))


class ThreadsInProcessesTest(unittest.TestCase):
    def test_three_processes_with_six_threads_each(self):
        q = mp.Queue()
        procs = [mp.Process(target=process_with_threads, args=(q, i, 6, 400)) for i in range(3)]
        for p in procs:
            p.start()
        got = sorted(q.get(timeout=60) for _ in procs)
        for p in procs:
            p.join(timeout=60)
        self.assertEqual(got, [(i, 2400) for i in range(3)])

    def test_single_process_many_threads(self):
        q = mp.Queue()
        p = mp.Process(target=process_with_threads, args=(q, 9, 20, 100))
        p.start()
        self.assertEqual(q.get(timeout=60), (9, 2000))
        p.join(timeout=60)


if __name__ == "__main__":
    unittest.main()
