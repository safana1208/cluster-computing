"""BoundedSemaphore: over-release is an error; a connection-pool pattern stays within bounds.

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


class Pool:
    def __init__(self, size):
        self.slots = threading.BoundedSemaphore(size)
        self.lock = threading.Lock()
        self.used = 0
        self.peak = 0

    def use(self, seed):
        with self.slots:
            with self.lock:
                self.used += 1
                self.peak = max(self.peak, self.used)
            spin(seed, 8000)
            with self.lock:
                self.used -= 1


class BoundedSemaphoreTest(unittest.TestCase):
    def test_over_release_raises(self):
        sem = threading.BoundedSemaphore(2)
        spin(1, 50000)
        with self.assertRaises(ValueError):
            sem.release()

    def test_pool_never_exceeds_size(self):
        pool = Pool(3)
        ts = [threading.Thread(target=pool.use, args=(i,)) for i in range(24)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertLessEqual(pool.peak, 3)
        self.assertEqual(pool.used, 0)

    def test_every_slot_is_returned(self):
        sem = threading.BoundedSemaphore(4)
        for _ in range(4):
            sem.acquire()
        for _ in range(4):
            sem.release()
        spin(2, 60000)
        self.assertTrue(all(sem.acquire(blocking=False) for _ in range(4)))


if __name__ == "__main__":
    unittest.main()
