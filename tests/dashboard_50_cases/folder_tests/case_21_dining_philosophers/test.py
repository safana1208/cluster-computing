"""Dining philosophers: resource ordering avoids deadlock and every philosopher eats.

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


def dine(n, meals):
    forks = [threading.Lock() for _ in range(n)]
    eaten = [0] * n

    def philosopher(i):
        left, right = i, (i + 1) % n
        first, second = min(left, right), max(left, right)     # ordered acquisition: no cycle, no deadlock
        for m in range(meals):
            with forks[first]:
                with forks[second]:
                    spin(i * 1000 + m, 60)
                    eaten[i] += 1

    ts = [threading.Thread(target=philosopher, args=(i,)) for i in range(n)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout=60)
    return eaten, any(t.is_alive() for t in ts)


class DiningPhilosophersTest(unittest.TestCase):
    def test_five_philosophers(self):
        eaten, stuck = dine(5, 600)
        self.assertFalse(stuck)
        self.assertEqual(eaten, [600] * 5)

    def test_twelve_philosophers(self):
        eaten, stuck = dine(12, 250)
        self.assertFalse(stuck)
        self.assertEqual(sum(eaten), 3000)

    def test_two_philosophers_share_both_forks(self):
        eaten, stuck = dine(2, 1500)
        self.assertFalse(stuck)
        self.assertEqual(eaten, [1500, 1500])


if __name__ == "__main__":
    unittest.main()
