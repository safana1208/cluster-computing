"""Mutexes without deadlock: money transfers lock accounts in a fixed order; a timeout detects contention.

A unittest program: Standard mode runs all tests in one process, Distributed mode runs
each test method as its own task on the Worker Nodes."""

import hashlib
import threading
import unittest


def work(seed, rounds):
    """CPU work so each part takes measurable time."""
    h = str(seed).encode()
    for _ in range(rounds):
        h = hashlib.sha256(h).digest()
    return h.hex()


class Accounts:
    def __init__(self, n, balance):
        self.balance = [balance] * n
        self.locks = [threading.Lock() for _ in range(n)]

    def transfer(self, src, dst, amount):
        a, b = sorted((src, dst))
        with self.locks[a], self.locks[b]:
            if self.balance[src] >= amount:
                self.balance[src] -= amount
                self.balance[dst] += amount


class DeadlockFreeTest(unittest.TestCase):
    def test_opposite_directions_finish(self):
        acc = Accounts(2, 5000)

        def mover(src, dst):
            for i in range(2500):
                work(i, 3)
                acc.transfer(src, dst, 1)

        ts = [threading.Thread(target=mover, args=d) for d in ((0, 1), (1, 0), (0, 1), (1, 0))]
        for t in ts:
            t.start()
        for t in ts:
            t.join(timeout=60)
        self.assertFalse(any(t.is_alive() for t in ts))
        self.assertEqual(sum(acc.balance), 10000)

    def test_total_is_conserved(self):
        acc = Accounts(8, 100)

        def mover(seed):
            for i in range(800):
                acc.transfer((seed + i) % 8, (seed * 3 + i + 1) % 8, i % 7)

        ts = [threading.Thread(target=mover, args=(s,)) for s in range(6)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(timeout=60)
        self.assertEqual(sum(acc.balance), 800)

    def test_try_lock_with_timeout(self):
        lock = threading.Lock()
        lock.acquire()
        work(1, 30000)
        self.assertFalse(lock.acquire(timeout=0.05))
        lock.release()


if __name__ == "__main__":
    unittest.main()
