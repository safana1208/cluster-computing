"""ThreadPoolExecutor.map: parallel hashing must equal the sequential result, in order.

expect: TEST_SUITE passed
"""

import hashlib
import unittest
from concurrent.futures import ThreadPoolExecutor


def spin(seed, rounds):
    """CPU work, so every test takes measurable time (and the distributed run has something to win)."""
    h = str(seed).encode()
    for _ in range(rounds):
        h = hashlib.sha256(h).digest()
    return h


def digest(n):
    return spin(n, 400).hex()[:12]


class ThreadPoolHashingTest(unittest.TestCase):
    def test_map_preserves_order(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            out = list(pool.map(digest, range(600)))
        self.assertEqual(out, [digest(n) for n in range(600)])

    def test_chunksize_does_not_change_results(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            a = list(pool.map(digest, range(300), chunksize=1))
        with ThreadPoolExecutor(max_workers=4) as pool:
            b = list(pool.map(digest, range(300), chunksize=50))
        self.assertEqual(a, b)

    def test_single_worker_pool(self):
        with ThreadPoolExecutor(max_workers=1) as pool:
            out = list(pool.map(digest, range(400)))
        self.assertEqual(len(set(out)), 400)


if __name__ == "__main__":
    unittest.main()
