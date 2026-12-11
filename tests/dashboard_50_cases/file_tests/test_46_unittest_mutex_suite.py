"""Standalone unittest suite: mutex and thread tests, one test method per cluster task.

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


def locked_total(threads, n):
    lock, box = threading.Lock(), {"v": 0}

    def w(i):
        for j in range(n):
            spin(i + j, 10)
            with lock:
                box["v"] += 1

    ts = [threading.Thread(target=w, args=(i,)) for i in range(threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return box["v"]


class MutexSuite(unittest.TestCase):
    def test_4_threads(self):
        self.assertEqual(locked_total(4, 4000), 16000)

    def test_16_threads(self):
        self.assertEqual(locked_total(16, 1000), 16000)

    def test_64_threads(self):
        self.assertEqual(locked_total(64, 250), 16000)

    def test_lock_state_after_use(self):
        lock = threading.Lock()
        with lock:
            spin(0, 80000)
        self.assertFalse(lock.locked())


if __name__ == "__main__":
    unittest.main()
