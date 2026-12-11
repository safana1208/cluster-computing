"""Readers-writers lock: many readers share a cache, writers update it exclusively.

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


class RWLock:
    def __init__(self):
        self._cond = threading.Condition()
        self._readers = 0
        self._writing = False

    def read_acquire(self):
        with self._cond:
            self._cond.wait_for(lambda: not self._writing)
            self._readers += 1

    def read_release(self):
        with self._cond:
            self._readers -= 1
            self._cond.notify_all()

    def write_acquire(self):
        with self._cond:
            self._cond.wait_for(lambda: not self._writing and self._readers == 0)
            self._writing = True

    def write_release(self):
        with self._cond:
            self._writing = False
            self._cond.notify_all()


class ReadersWritersTest(unittest.TestCase):
    def test_readers_never_see_half_written_data(self):
        lock, cache, torn = RWLock(), {"version": 0, "copy": 0}, []

        def writer():
            for _ in range(300):
                lock.write_acquire()
                cache["version"] += 1
                work(0, 10)
                cache["copy"] = cache["version"]
                lock.write_release()

        def reader():
            for i in range(600):
                lock.read_acquire()
                if cache["version"] != cache["copy"]:
                    torn.append(dict(cache))
                lock.read_release()

        ts = [threading.Thread(target=writer) for _ in range(2)] + [threading.Thread(target=reader) for _ in range(5)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(torn, [])
        self.assertEqual(cache["version"], 600)

    def test_several_readers_at_once(self):
        lock, peak, inside, guard = RWLock(), [0], [0], threading.Lock()
        gate = threading.Barrier(4)

        def reader():
            lock.read_acquire()
            with guard:
                inside[0] += 1
                peak[0] = max(peak[0], inside[0])
            gate.wait()
            with guard:
                inside[0] -= 1
            lock.read_release()

        ts = [threading.Thread(target=reader) for _ in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(peak[0], 4)


if __name__ == "__main__":
    unittest.main()
