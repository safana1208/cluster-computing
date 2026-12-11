"""Barrier: a particle simulation where every thread finishes step k before any starts step k+1.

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


def simulate(n_threads, steps):
    positions = [0] * n_threads
    snapshots = []
    barrier = threading.Barrier(n_threads, action=lambda: snapshots.append(list(positions)))

    def particle(i):
        for s in range(steps):
            work(i * 100 + s, 800)
            positions[i] += i + 1
            barrier.wait()

    ts = [threading.Thread(target=particle, args=(i,)) for i in range(n_threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return snapshots


class BarrierSimulationTest(unittest.TestCase):
    def test_snapshots_are_consistent(self):
        snaps = simulate(5, 6)
        self.assertEqual(snaps, [[(i + 1) * (s + 1) for i in range(5)] for s in range(6)])

    def test_many_threads(self):
        snaps = simulate(12, 3)
        self.assertEqual(snaps[-1], [(i + 1) * 3 for i in range(12)])

    def test_abort_breaks_the_barrier(self):
        barrier = threading.Barrier(2)
        barrier.abort()
        work(0, 30000)
        with self.assertRaises(threading.BrokenBarrierError):
            barrier.wait(timeout=1)


if __name__ == "__main__":
    unittest.main()
