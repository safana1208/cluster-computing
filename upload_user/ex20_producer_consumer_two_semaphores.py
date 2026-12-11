"""Classic producer-consumer with two counting semaphores (empty/full slots) and a mutex.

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


class RingBuffer:
    def __init__(self, size):
        self.buf = [None] * size
        self.size = size
        self.head = self.tail = 0
        self.empty = threading.Semaphore(size)
        self.full = threading.Semaphore(0)
        self.mutex = threading.Lock()

    def put(self, x):
        self.empty.acquire()
        with self.mutex:
            self.buf[self.tail] = x
            self.tail = (self.tail + 1) % self.size
        self.full.release()

    def get(self):
        self.full.acquire()
        with self.mutex:
            x = self.buf[self.head]
            self.head = (self.head + 1) % self.size
        self.empty.release()
        return x


class TwoSemaphoreTest(unittest.TestCase):
    def run_pc(self, size, producers, consumers, each):
        rb, out, lock = RingBuffer(size), [], threading.Lock()
        total = producers * each

        def produce(p):
            for i in range(each):
                work(i, 20)
                rb.put((p, i))

        def consume(n):
            for _ in range(n):
                x = rb.get()
                with lock:
                    out.append(x)

        shares = [total // consumers + (c < total % consumers) for c in range(consumers)]
        ts = [threading.Thread(target=produce, args=(p,)) for p in range(producers)]
        ts += [threading.Thread(target=consume, args=(s,)) for s in shares]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        return out

    def test_nothing_lost_or_duplicated(self):
        out = self.run_pc(8, 3, 3, 600)
        self.assertEqual(sorted(out), sorted((p, i) for p in range(3) for i in range(600)))

    def test_one_slot_buffer(self):
        out = self.run_pc(1, 1, 1, 800)
        self.assertEqual(out, [(0, i) for i in range(800)])

    def test_more_consumers_than_producers(self):
        out = self.run_pc(4, 1, 5, 1000)
        self.assertEqual(len(set(out)), 1000)


if __name__ == "__main__":
    unittest.main()
