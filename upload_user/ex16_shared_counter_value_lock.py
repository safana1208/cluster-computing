"""Shared memory + process mutex: 4 processes increment one shared counter; with a Lock the total is exact.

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


def add(counter, lock, times):
    for i in range(times):
        work(i, 5)
        with lock:
            counter.value += 1


def record(arr, lock, idx, value):
    with lock:
        arr[idx] = value


class SharedCounterTest(unittest.TestCase):
    def test_locked_counter_is_exact(self):
        counter, lock = mp.Value("i", 0), mp.Lock()
        procs = [mp.Process(target=add, args=(counter, lock, 2000)) for _ in range(4)]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=60)
        self.assertEqual(counter.value, 8000)

    def test_processes_fill_a_shared_array(self):
        arr, lock = mp.Array("d", 8), mp.Lock()
        procs = [mp.Process(target=record, args=(arr, lock, i, i * 1.5)) for i in range(8)]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=60)
        work(1, 30000)
        self.assertEqual(list(arr), [i * 1.5 for i in range(8)])


if __name__ == "__main__":
    unittest.main()
