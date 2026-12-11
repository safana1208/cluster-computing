"""multiprocessing.Pool: CPU-bound work in child processes equals the sequential result.

expect: TEST_SUITE passed
"""

import hashlib
import multiprocessing as mp
import unittest


def spin(seed, rounds):
    """CPU work, so every test takes measurable time (and the distributed run has something to win)."""
    h = str(seed).encode()
    for _ in range(rounds):
        h = hashlib.sha256(h).digest()
    return h


def heavy(n):
    return spin(n, 3000).hex()[:10]


class MultiprocessingPoolTest(unittest.TestCase):
    def test_pool_map_equals_sequential(self):
        with mp.Pool(4) as pool:
            out = pool.map(heavy, range(80))
        self.assertEqual(out, [heavy(n) for n in range(80)])

    def test_starmap(self):
        with mp.Pool(3) as pool:
            out = pool.starmap(pow, [(2, k) for k in range(40)])
        spin(0, 100000)
        self.assertEqual(out, [2 ** k for k in range(40)])

    def test_apply_async_collects_every_result(self):
        with mp.Pool(4) as pool:
            handles = [pool.apply_async(heavy, (n,)) for n in range(40)]
            out = [h.get(timeout=60) for h in handles]
        self.assertEqual(len(set(out)), 40)


if __name__ == "__main__":
    unittest.main()
