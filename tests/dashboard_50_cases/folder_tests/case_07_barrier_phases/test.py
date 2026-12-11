"""Barrier: threads compute in phases; no thread starts phase k+1 before all finish phase k.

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


def phased(threads, phases):
    barrier = threading.Barrier(threads)
    log, lock = [], threading.Lock()

    def worker(i):
        for p in range(phases):
            spin(i * 31 + p, 3000)
            with lock:
                log.append(p)
            barrier.wait()

    ts = [threading.Thread(target=worker, args=(i,)) for i in range(threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return log


class BarrierTest(unittest.TestCase):
    def test_phases_never_interleave(self):
        log = phased(6, 8)
        self.assertEqual(log, sorted(log))          # every phase-p entry precedes every phase-(p+1) entry

    def test_many_threads(self):
        log = phased(16, 4)
        self.assertEqual(len(log), 64)
        self.assertEqual(log, sorted(log))

    def test_broken_barrier_is_reported(self):
        barrier = threading.Barrier(3)
        errors = []

        def waiter():
            try:
                barrier.wait(timeout=0.2)
            except threading.BrokenBarrierError:
                errors.append("broken")

        ts = [threading.Thread(target=waiter) for _ in range(2)]   # only 2 of 3 parties arrive
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        spin(0, 60000)
        self.assertEqual(errors, ["broken", "broken"])


if __name__ == "__main__":
    unittest.main()
