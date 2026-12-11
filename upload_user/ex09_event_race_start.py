"""Event: runners wait at the start line; one Event starts all of them at the same moment.

A unittest program: Standard mode runs all tests in one process, Distributed mode runs
each test method as its own task on the Worker Nodes."""

import hashlib
import threading
import time
import unittest


def work(seed, rounds):
    """CPU work so each part takes measurable time."""
    h = str(seed).encode()
    for _ in range(rounds):
        h = hashlib.sha256(h).digest()
    return h.hex()


class EventStartTest(unittest.TestCase):
    def test_nobody_starts_before_the_signal(self):
        start = threading.Event()
        lined_up = threading.Barrier(9)
        finished, lock = [], threading.Lock()

        def runner(i):
            lined_up.wait()
            start.wait()
            result = work(i, 3000)
            with lock:
                finished.append(result)

        ts = [threading.Thread(target=runner, args=(i,)) for i in range(8)]
        for t in ts:
            t.start()
        lined_up.wait()
        time.sleep(0.05)
        self.assertEqual(finished, [])
        start.set()
        for t in ts:
            t.join()
        self.assertEqual(len(finished), 8)

    def test_wait_with_timeout(self):
        ev = threading.Event()
        work(1, 30000)
        self.assertFalse(ev.wait(timeout=0.05))
        threading.Timer(0.02, ev.set).start()
        self.assertTrue(ev.wait(timeout=2))

    def test_stop_flag_ends_workers(self):
        stop, rounds = threading.Event(), []

        def loop():
            n = 0
            while not stop.is_set():
                work(n, 200)
                n += 1
            rounds.append(n)

        t = threading.Thread(target=loop)
        t.start()
        time.sleep(0.1)
        stop.set()
        t.join(timeout=5)
        self.assertFalse(t.is_alive())
        self.assertGreater(rounds[0], 0)


if __name__ == "__main__":
    unittest.main()
