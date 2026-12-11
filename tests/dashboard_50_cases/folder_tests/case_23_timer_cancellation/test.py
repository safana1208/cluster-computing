"""threading.Timer: timers fire once, can be cancelled before firing, and run in their own thread.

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


class TimerTest(unittest.TestCase):
    def test_timer_fires_once(self):
        fired = []
        t = threading.Timer(0.05, lambda: fired.append(threading.current_thread().name))
        t.start()
        t.join()
        spin(0, 60000)
        self.assertEqual(len(fired), 1)
        self.assertNotEqual(fired[0], threading.main_thread().name)

    def test_cancelled_timer_never_fires(self):
        fired = []
        t = threading.Timer(0.3, lambda: fired.append(1))
        t.start()
        t.cancel()
        t.join()
        spin(1, 60000)
        self.assertEqual(fired, [])

    def test_many_timers_all_fire(self):
        lock, fired = threading.Lock(), []

        def hit(i):
            with lock:
                fired.append(i)

        timers = [threading.Timer(0.01 * (i % 5), hit, args=(i,)) for i in range(30)]
        for t in timers:
            t.start()
        for t in timers:
            t.join()
        spin(2, 60000)
        self.assertEqual(sorted(fired), list(range(30)))


if __name__ == "__main__":
    unittest.main()
