"""ProcessPoolExecutor: futures, as_completed, exceptions from child processes and result timeouts.

A unittest program: Standard mode runs all tests in one process, Distributed mode runs
each test method as its own task on the Worker Nodes."""

import hashlib
import time
import unittest
from concurrent.futures import ProcessPoolExecutor, TimeoutError, as_completed


def work(seed, rounds):
    """CPU work so each part takes measurable time."""
    h = str(seed).encode()
    for _ in range(rounds):
        h = hashlib.sha256(h).digest()
    return h.hex()


def job(n):
    if n == 13:
        raise ValueError("unlucky job")
    return n, work(n, 1500)[:6]


def slow():
    time.sleep(1)
    return "done"


class ProcessPoolExecutorTest(unittest.TestCase):
    def test_as_completed_collects_everything(self):
        with ProcessPoolExecutor(max_workers=4) as ex:
            futures = [ex.submit(job, n) for n in range(30) if n != 13]
            got = sorted(f.result() for f in as_completed(futures))
        self.assertEqual(got, [job(n) for n in range(30) if n != 13])

    def test_exception_crosses_the_process_boundary(self):
        with ProcessPoolExecutor(max_workers=2) as ex:
            fut = ex.submit(job, 13)
            with self.assertRaisesRegex(ValueError, "unlucky"):
                fut.result(timeout=60)

    def test_timeout_then_result(self):
        with ProcessPoolExecutor(max_workers=1) as ex:
            fut = ex.submit(slow)
            with self.assertRaises(TimeoutError):
                fut.result(timeout=0.1)
            self.assertEqual(fut.result(timeout=30), "done")


if __name__ == "__main__":
    unittest.main()
