"""Deadlock avoidance: global lock ordering lets opposite transfers run without deadlock.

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


class Bank:
    def __init__(self, n, start):
        self.balances = [start] * n
        self.locks = [threading.Lock() for _ in range(n)]

    def transfer(self, a, b, amount):
        first, second = sorted((a, b))              # always lock the lower index first
        with self.locks[first]:
            with self.locks[second]:
                self.balances[a] -= amount
                self.balances[b] += amount


class DeadlockAvoidanceTest(unittest.TestCase):
    def test_opposite_transfers_finish(self):
        bank = Bank(2, 100000)

        def forth():
            for i in range(3000):
                spin(i, 4)
                bank.transfer(0, 1, 1)

        def back():
            for i in range(3000):
                spin(i, 4)
                bank.transfer(1, 0, 1)

        ts = [threading.Thread(target=f) for f in (forth, back, forth, back)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(timeout=60)
        self.assertFalse(any(t.is_alive() for t in ts), "deadlock")
        self.assertEqual(bank.balances, [100000, 100000])

    def test_money_is_conserved_with_many_accounts(self):
        bank = Bank(10, 1000)

        def shuffle(seed):
            for i in range(1500):
                a, b = (seed * 7 + i) % 10, (seed * 3 + i * 5 + 1) % 10
                if a != b:
                    spin(i, 3)
                    bank.transfer(a, b, (i % 5) + 1)

        ts = [threading.Thread(target=shuffle, args=(s,)) for s in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(timeout=60)
        self.assertEqual(sum(bank.balances), 10000)

    def test_timeout_detects_a_held_lock(self):
        lock = threading.Lock()
        lock.acquire()
        spin(1, 50000)
        self.assertFalse(lock.acquire(timeout=0.05))   # would-be deadlock is detected, not waited on forever
        lock.release()


if __name__ == "__main__":
    unittest.main()
