"""Semaphore: never more than N threads inside the guarded section at once.

expect: TEST_SUITE passed
"""

import hashlib
import threading
import unittest


def spin(seed, rounds):
    """CPU work, so every test takes measurable time (and the distributed run has something to win)."""
    h = str(seed).encode()
    for _ in range(rounds):
        h = hashlib.sha256(h).digest()
    return h


def max_concurrency(limit, threads, work):
    sem = threading.Semaphore(limit)
    guard = threading.Lock()
    state = {"inside": 0, "peak": 0}

    def worker(i):
        with sem:
            with guard:
                state["inside"] += 1
                state["peak"] = max(state["peak"], state["inside"])
            spin(i, work)
            with guard:
                state["inside"] -= 1

    ts = [threading.Thread(target=worker, args=(i,)) for i in range(threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return state


class SemaphoreLimitTest(unittest.TestCase):
    def test_limit_2(self):
        s = max_concurrency(2, 12, 15000)
        self.assertLessEqual(s["peak"], 2)
        self.assertEqual(s["inside"], 0)

    def test_limit_5(self):
        s = max_concurrency(5, 20, 12000)
        self.assertLessEqual(s["peak"], 5)
        self.assertEqual(s["inside"], 0)

    def test_limit_1_is_a_mutex(self):
        s = max_concurrency(1, 10, 15000)
        self.assertEqual(s["peak"], 1)

    def test_acquire_timeout_when_exhausted(self):
        sem = threading.Semaphore(1)
        sem.acquire()
        spin(5, 60000)
        self.assertFalse(sem.acquire(timeout=0.05))
        sem.release()
        self.assertTrue(sem.acquire(timeout=0.05))


if __name__ == "__main__":
    unittest.main()
