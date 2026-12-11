"""Lock timeouts: timed and non-blocking acquire under contention; no thread waits forever.

expect: TEST_SUITE passed
"""

import hashlib
import threading
import time
import unittest


def spin(seed, rounds):
    """CPU work, so every test takes measurable time (and the distributed run has something to win)."""
    h = str(seed).encode()
    for _ in range(rounds):
        h = hashlib.sha256(h).digest()
    return h


class LockTimeoutTest(unittest.TestCase):
    def test_timed_acquire_waits_about_the_timeout(self):
        lock = threading.Lock()
        lock.acquire()
        t0 = time.monotonic()
        ok = lock.acquire(timeout=0.2)
        waited = time.monotonic() - t0
        lock.release()
        spin(0, 40000)
        self.assertFalse(ok)
        self.assertGreaterEqual(waited, 0.15)

    def test_try_lock_counts_successes(self):
        lock = threading.Lock()
        stats = {"got": 0, "missed": 0}
        guard = threading.Lock()

        def worker(i):
            for j in range(400):
                if lock.acquire(blocking=False):
                    try:
                        spin(i + j, 30)
                        with guard:
                            stats["got"] += 1
                    finally:
                        lock.release()
                else:
                    with guard:
                        stats["missed"] += 1

        ts = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(stats["got"] + stats["missed"], 2400)
        self.assertGreater(stats["got"], 0)

    def test_released_lock_is_acquired_immediately(self):
        lock = threading.Lock()
        spin(3, 40000)
        self.assertTrue(lock.acquire(timeout=0.01))
        lock.release()


if __name__ == "__main__":
    unittest.main()
