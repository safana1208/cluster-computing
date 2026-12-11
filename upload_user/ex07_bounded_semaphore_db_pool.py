"""BoundedSemaphore: a database connection pool that can never hand out more than its size.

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


class ConnectionPool:
    def __init__(self, size):
        self.size = size
        self.sem = threading.BoundedSemaphore(size)
        self.free = list(range(size))
        self.lock = threading.Lock()

    def query(self, q):
        with self.sem:
            with self.lock:
                conn = self.free.pop()
            try:
                return conn, work(q, 1500)
            finally:
                with self.lock:
                    self.free.append(conn)


class BoundedSemaphorePoolTest(unittest.TestCase):
    def test_connections_are_reused(self):
        pool, used, lock = ConnectionPool(2), set(), threading.Lock()

        def client(i):
            conn, _ = pool.query(i)
            with lock:
                used.add(conn)

        ts = [threading.Thread(target=client, args=(i,)) for i in range(20)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertLessEqual(used, {0, 1})
        self.assertEqual(sorted(pool.free), [0, 1])

    def test_extra_release_is_an_error(self):
        pool = ConnectionPool(3)
        work(0, 30000)
        with self.assertRaises(ValueError):
            pool.sem.release()

    def test_pool_size_respected_under_load(self):
        pool = ConnectionPool(4)
        ts = [threading.Thread(target=pool.query, args=(i,)) for i in range(30)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(len(pool.free), 4)


if __name__ == "__main__":
    unittest.main()
