"""Futures: exceptions raised in pool threads propagate through result(); other tasks finish.

expect: TEST_SUITE passed
"""

import hashlib
import unittest
from concurrent.futures import ThreadPoolExecutor, wait


def spin(seed, rounds):
    """CPU work, so every test takes measurable time (and the distributed run has something to win)."""
    h = str(seed).encode()
    for _ in range(rounds):
        h = hashlib.sha256(h).digest()
    return h


def job(n):
    spin(n, 3000)
    if n % 7 == 3:
        raise ValueError(f"bad input {n}")
    return n * n


class FuturesExceptionTest(unittest.TestCase):
    def test_exception_is_reraised_by_result(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            fut = pool.submit(job, 3)
            with self.assertRaisesRegex(ValueError, "bad input 3"):
                fut.result()

    def test_failures_do_not_stop_other_tasks(self):
        with ThreadPoolExecutor(max_workers=6) as pool:
            futures = [pool.submit(job, n) for n in range(42)]
            wait(futures)
        ok = [f.result() for f in futures if f.exception() is None]
        failed = [f for f in futures if f.exception() is not None]
        self.assertEqual(len(failed), 6)
        self.assertEqual(sum(ok), sum(n * n for n in range(42) if n % 7 != 3))

    def test_map_stops_at_the_first_failure(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            it = pool.map(job, range(10))
            self.assertEqual([next(it), next(it), next(it)], [0, 1, 4])
            with self.assertRaises(ValueError):
                next(it)


if __name__ == "__main__":
    unittest.main()
