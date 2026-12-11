"""Process failures: a crashing or terminated child is detected by its exit code; the parent carries on.

expect: TEST_SUITE passed
"""

import hashlib
import multiprocessing as mp
import sys
import time
import unittest


def spin(seed, rounds):
    """CPU work, so every test takes measurable time (and the distributed run has something to win)."""
    h = str(seed).encode()
    for _ in range(rounds):
        h = hashlib.sha256(h).digest()
    return h


def crash(code):
    sys.exit(code)


def raises():
    raise RuntimeError("child failed")


def sleeper():
    time.sleep(30)


def risky(n):
    if n == 5:
        raise ValueError("task 5 failed")
    return spin(n, 500).hex()[:6]


class ProcessCrashTest(unittest.TestCase):
    def test_exit_code_is_reported(self):
        p = mp.Process(target=crash, args=(3,))
        p.start()
        p.join(timeout=60)
        spin(0, 50000)
        self.assertEqual(p.exitcode, 3)

    def test_uncaught_exception_gives_exit_code_1(self):
        p = mp.Process(target=raises)
        p.start()
        p.join(timeout=60)
        self.assertEqual(p.exitcode, 1)

    def test_terminated_child_is_detected(self):
        p = mp.Process(target=sleeper)
        p.start()
        p.terminate()
        p.join(timeout=60)
        self.assertLess(p.exitcode, 0)            # killed by a signal
        self.assertFalse(p.is_alive())

    def test_pool_survives_a_failing_task(self):
        with mp.Pool(3) as pool:
            handles = [pool.apply_async(risky, (n,)) for n in range(10)]
            ok, failed = [], 0
            for h in handles:
                try:
                    ok.append(h.get(timeout=60))
                except ValueError:
                    failed += 1
        self.assertEqual((len(ok), failed), (9, 1))


if __name__ == "__main__":
    unittest.main()
