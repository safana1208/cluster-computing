"""multiprocessing.Pool: CPU work spread over 4 processes with map, imap and apply_async.

A unittest program: Standard mode runs all tests in one process, Distributed mode runs
each test method as its own task on the Worker Nodes."""

import hashlib
import multiprocessing as mp
import unittest


def work(seed, rounds):
    """CPU work so each part takes measurable time."""
    h = str(seed).encode()
    for _ in range(rounds):
        h = hashlib.sha256(h).digest()
    return h.hex()


def heavy(n):
    return work(n, 2000)[:8]


class PoolTest(unittest.TestCase):
    def test_map_equals_sequential(self):
        with mp.Pool(4) as pool:
            got = pool.map(heavy, range(60))
        self.assertEqual(got, [heavy(n) for n in range(60)])

    def test_imap_keeps_order(self):
        with mp.Pool(3) as pool:
            got = list(pool.imap(heavy, range(30), chunksize=4))
        self.assertEqual(got, [heavy(n) for n in range(30)])

    def test_apply_async_callbacks(self):
        results = []
        with mp.Pool(4) as pool:
            for n in range(20):
                pool.apply_async(heavy, (n,), callback=results.append)
            pool.close()
            pool.join()
        self.assertEqual(sorted(results), sorted(heavy(n) for n in range(20)))


if __name__ == "__main__":
    unittest.main()
