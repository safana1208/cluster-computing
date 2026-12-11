"""Mutex: threads increment a shared counter under threading.Lock; totals must be exact.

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


def count_with_lock(threads, per_thread):
    lock = threading.Lock()
    box = {"n": 0}

    def worker(i):
        for j in range(per_thread):
            spin(i * per_thread + j, 12)
            with lock:
                box["n"] += 1

    ts = [threading.Thread(target=worker, args=(i,)) for i in range(threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return box["n"]


class MutexCounterTest(unittest.TestCase):
    def test_8_threads_exact_total(self):
        self.assertEqual(count_with_lock(8, 2500), 20000)

    def test_32_threads_exact_total(self):
        self.assertEqual(count_with_lock(32, 600), 19200)

    def test_lock_is_released_after_an_exception(self):
        lock = threading.Lock()
        with self.assertRaises(ZeroDivisionError):
            with lock:
                spin(1, 50000)
                1 / 0
        self.assertFalse(lock.locked())

    def test_nonblocking_acquire_fails_while_held(self):
        lock = threading.Lock()
        lock.acquire()
        results = []
        t = threading.Thread(target=lambda: results.append(lock.acquire(blocking=False)))
        t.start()
        t.join()
        lock.release()
        spin(2, 60000)
        self.assertEqual(results, [False])


if __name__ == "__main__":
    unittest.main()
