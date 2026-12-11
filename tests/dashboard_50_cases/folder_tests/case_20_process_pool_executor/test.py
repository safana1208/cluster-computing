"""ProcessPoolExecutor: futures, timeouts and cancellation of not-yet-started work.

expect: TEST_SUITE passed
"""

import hashlib
import time
import unittest
from concurrent.futures import ProcessPoolExecutor, TimeoutError as FutureTimeout


def spin(seed, rounds):
    """CPU work, so every test takes measurable time (and the distributed run has something to win)."""
    h = str(seed).encode()
    for _ in range(rounds):
        h = hashlib.sha256(h).digest()
    return h


def heavy(n):
    return spin(n, 4000).hex()[:8]


def slow():
    time.sleep(2)
    return "late"


class ProcessPoolExecutorTest(unittest.TestCase):
    def test_map_equals_sequential(self):
        with ProcessPoolExecutor(max_workers=4) as ex:
            out = list(ex.map(heavy, range(40)))
        self.assertEqual(out, [heavy(n) for n in range(40)])

    def test_result_timeout(self):
        with ProcessPoolExecutor(max_workers=1) as ex:
            fut = ex.submit(slow)
            with self.assertRaises(FutureTimeout):
                fut.result(timeout=0.1)
            self.assertEqual(fut.result(timeout=30), "late")

    def test_queued_futures_can_be_cancelled(self):
        with ProcessPoolExecutor(max_workers=1) as ex:
            running = ex.submit(slow)
            queued = [ex.submit(heavy, n) for n in range(20)]
            cancelled = sum(f.cancel() for f in queued[5:])
            running.result(timeout=30)
        self.assertGreater(cancelled, 0)


if __name__ == "__main__":
    unittest.main()
