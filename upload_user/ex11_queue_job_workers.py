"""queue.Queue: a job queue served by worker threads, with task_done() and join().

A unittest program: Standard mode runs all tests in one process, Distributed mode runs
each test method as its own task on the Worker Nodes."""

import hashlib
import queue
import threading
import unittest


def work(seed, rounds):
    """CPU work so each part takes measurable time."""
    h = str(seed).encode()
    for _ in range(rounds):
        h = hashlib.sha256(h).digest()
    return h.hex()


def process_jobs(jobs, n_workers):
    q, results, lock = queue.Queue(), {}, threading.Lock()

    def worker():
        while True:
            job = q.get()
            if job is None:
                q.task_done()
                return
            value = work(job, 300)
            with lock:
                results[job] = value
            q.task_done()

    ts = [threading.Thread(target=worker) for _ in range(n_workers)]
    for t in ts:
        t.start()
    for j in jobs:
        q.put(j)
    q.join()
    for _ in ts:
        q.put(None)
    for t in ts:
        t.join()
    return results


class QueueWorkersTest(unittest.TestCase):
    def test_every_job_done_once(self):
        res = process_jobs(range(400), 6)
        self.assertEqual(sorted(res), list(range(400)))

    def test_results_match_sequential(self):
        res = process_jobs(range(150), 3)
        self.assertEqual(res, {j: work(j, 300) for j in range(150)})

    def test_priority_queue_order(self):
        pq = queue.PriorityQueue()
        for p in (5, 1, 4, 2, 3):
            pq.put((p, f"task{p}"))
        work(0, 30000)
        self.assertEqual([pq.get()[1] for _ in range(5)], [f"task{i}" for i in range(1, 6)])


if __name__ == "__main__":
    unittest.main()
