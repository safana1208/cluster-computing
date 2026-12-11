"""Readers-writers lock built on a Condition: readers share, writers are exclusive; config read from this folder.

expect: TEST_SUITE passed
"""

import hashlib
import json
import threading
import unittest


def spin(seed, rounds):
    """CPU work, so every test takes measurable time (and the distributed run has something to win)."""
    h = str(seed).encode()
    for _ in range(rounds):
        h = hashlib.sha256(h).digest()
    return h


class RWLock:
    def __init__(self):
        self.cond = threading.Condition()
        self.readers = 0
        self.writer = False

    def acquire_read(self):
        with self.cond:
            while self.writer:
                self.cond.wait()
            self.readers += 1

    def release_read(self):
        with self.cond:
            self.readers -= 1
            self.cond.notify_all()

    def acquire_write(self):
        with self.cond:
            while self.writer or self.readers:
                self.cond.wait()
            self.writer = True

    def release_write(self):
        with self.cond:
            self.writer = False
            self.cond.notify_all()


class ReadersWritersTest(unittest.TestCase):
    def setUp(self):
        with open("settings.json", encoding="utf-8") as fh:
            self.cfg = json.load(fh)

    def test_writers_are_exclusive_and_readers_see_consistent_pairs(self):
        rw, data, bad = RWLock(), {"a": 0, "b": 0}, []
        violations = {"n": 0}

        def writer(i):
            for j in range(self.cfg["writes"]):
                rw.acquire_write()
                if rw.readers:
                    violations["n"] += 1
                data["a"] += 1
                spin(i + j, 20)
                data["b"] += 1
                rw.release_write()

        def reader(i):
            for j in range(self.cfg["reads"]):
                rw.acquire_read()
                if data["a"] != data["b"]:
                    bad.append((data["a"], data["b"]))
                spin(i * j, 5)
                rw.release_read()

        ts = [threading.Thread(target=writer, args=(i,)) for i in range(self.cfg["writers"])]
        ts += [threading.Thread(target=reader, args=(i,)) for i in range(self.cfg["readers"])]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(bad, [])
        self.assertEqual(violations["n"], 0)
        self.assertEqual(data["a"], self.cfg["writers"] * self.cfg["writes"])

    def test_config_file_was_uploaded(self):
        spin(0, 50000)
        self.assertEqual(self.cfg["writers"], 3)


if __name__ == "__main__":
    unittest.main()
