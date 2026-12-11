"""Standalone unittest suite: semaphores and bounded semaphores keep their limits inside each test.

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


def peak(limit, threads, bounded=False):
    sem = threading.BoundedSemaphore(limit) if bounded else threading.Semaphore(limit)
    lock, st = threading.Lock(), {"in": 0, "peak": 0}

    def w(i):
        with sem:
            with lock:
                st["in"] += 1
                st["peak"] = max(st["peak"], st["in"])
            spin(i, 6000)
            with lock:
                st["in"] -= 1

    ts = [threading.Thread(target=w, args=(i,)) for i in range(threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return st["peak"]


class SemaphoreSuite(unittest.TestCase):
    def test_limit_3(self):
        self.assertLessEqual(peak(3, 18), 3)

    def test_limit_6_bounded(self):
        self.assertLessEqual(peak(6, 24, bounded=True), 6)

    def test_limit_1(self):
        self.assertEqual(peak(1, 10), 1)


if __name__ == "__main__":
    unittest.main()
