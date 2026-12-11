"""Shared memory between processes: Value/Array guarded by a multiprocessing Lock stay exact.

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


def bump(counter, lock, n):
    for i in range(n):
        spin(i, 10)
        with lock:
            counter.value += 1


def fill(arr, lock, offset, n):
    for i in range(n):
        with lock:
            arr[offset + i] = (offset + i) * 2


class SharedValueTest(unittest.TestCase):
    def test_value_with_lock_is_exact(self):
        counter, lock = mp.Value("i", 0), mp.Lock()
        ps = [mp.Process(target=bump, args=(counter, lock, 1500)) for _ in range(4)]
        for p in ps:
            p.start()
        for p in ps:
            p.join(timeout=60)
        self.assertEqual(counter.value, 6000)

    def test_shared_array_written_by_several_processes(self):
        arr, lock = mp.Array("i", 400), mp.Lock()
        ps = [mp.Process(target=fill, args=(arr, lock, k * 100, 100)) for k in range(4)]
        for p in ps:
            p.start()
        for p in ps:
            p.join(timeout=60)
        spin(0, 60000)
        self.assertEqual(list(arr), [i * 2 for i in range(400)])

    def test_value_get_lock(self):
        v = mp.Value("d", 1.5)
        with v.get_lock():
            v.value *= 2
        spin(1, 60000)
        self.assertEqual(v.value, 3.0)


if __name__ == "__main__":
    unittest.main()
