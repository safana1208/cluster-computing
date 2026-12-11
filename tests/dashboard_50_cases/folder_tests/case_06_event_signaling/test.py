"""Event: a start signal releases all waiting threads at once; wait() timeouts work.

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


class EventTest(unittest.TestCase):
    def test_start_gun_releases_everyone(self):
        go = threading.Event()
        ready = threading.Semaphore(0)
        done, lock = [], threading.Lock()

        def runner(i):
            ready.release()
            go.wait()
            r = spin(i, 6000)
            with lock:
                done.append(r)

        ts = [threading.Thread(target=runner, args=(i,)) for i in range(16)]
        for t in ts:
            t.start()
        for _ in ts:
            ready.acquire()
        self.assertEqual(done, [])          # nobody may start before the signal
        go.set()
        for t in ts:
            t.join()
        self.assertEqual(len(done), 16)

    def test_wait_timeout_returns_false(self):
        ev = threading.Event()
        spin(1, 80000)
        self.assertFalse(ev.wait(0.05))

    def test_clear_resets_the_event(self):
        ev = threading.Event()
        ev.set()
        self.assertTrue(ev.is_set())
        ev.clear()
        spin(2, 80000)
        self.assertFalse(ev.wait(0.01))


if __name__ == "__main__":
    unittest.main()
