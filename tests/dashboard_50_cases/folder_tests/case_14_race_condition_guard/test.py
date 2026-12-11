"""Race guard: read-modify-write with deliberate yields loses updates without a lock, never with one.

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


def increments(threads, per_thread, use_lock):
    lock = threading.Lock()
    box = {"n": 0}

    def worker():
        for _ in range(per_thread):
            if use_lock:
                with lock:
                    v = box["n"]
                    box["n"] = v + 1
            else:
                v = box["n"]
                time.sleep(0)             # give another thread the chance to interleave (forces the race)
                box["n"] = v + 1

    ts = [threading.Thread(target=worker) for _ in range(threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return box["n"]


class RaceConditionTest(unittest.TestCase):
    def test_locked_increments_are_exact(self):
        spin(0, 100000)
        self.assertEqual(increments(8, 3000, True), 24000)

    def test_unlocked_increments_never_exceed_the_total(self):
        n = increments(8, 3000, False)
        spin(1, 100000)
        self.assertLessEqual(n, 24000)       # lost updates are possible, extra updates are not

    def test_single_thread_needs_no_lock(self):
        spin(2, 100000)
        self.assertEqual(increments(1, 5000, False), 5000)


if __name__ == "__main__":
    unittest.main()
