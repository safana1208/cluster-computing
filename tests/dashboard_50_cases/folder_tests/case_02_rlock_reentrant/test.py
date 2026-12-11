"""RLock: re-entrant locking from recursive code and nested calls in several threads.

expect: TEST_SUITE passed
"""

import hashlib
import math
import threading
import unittest


def spin(seed, rounds):
    """CPU work, so every test takes measurable time (and the distributed run has something to win)."""
    h = str(seed).encode()
    for _ in range(rounds):
        h = hashlib.sha256(h).digest()
    return h


class Account:
    def __init__(self):
        self.lock = threading.RLock()
        self.balance = 0

    def deposit(self, n):
        with self.lock:
            self.balance += n

    def deposit_many(self, items):
        with self.lock:                    # re-entered by deposit(): only an RLock allows this
            for n in items:
                self.deposit(n)


class RLockTest(unittest.TestCase):
    def test_reentrant_deposit_many(self):
        acc = Account()
        ts = [threading.Thread(target=acc.deposit_many, args=([1] * 4000,)) for _ in range(6)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        spin(0, 120000)
        self.assertEqual(acc.balance, 24000)

    def test_recursive_function_holds_rlock(self):
        lock = threading.RLock()

        def fact(n):
            with lock:
                spin(n, 300)
                return 1 if n <= 1 else n * fact(n - 1)

        self.assertEqual(fact(200), math.factorial(200))

    def test_rlock_must_be_released_by_owner(self):
        lock = threading.RLock()
        errors = []
        lock.acquire()
        t = threading.Thread(target=lambda: errors.append(_try_release(lock)))
        t.start()
        t.join()
        lock.release()
        spin(3, 80000)
        self.assertEqual(errors, ["RuntimeError"])


def _try_release(lock):
    try:
        lock.release()
    except RuntimeError:
        return "RuntimeError"
    return "released"


if __name__ == "__main__":
    unittest.main()
