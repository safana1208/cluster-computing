"""Condition variable: bounded buffer with producers and consumers; nothing lost or duplicated.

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


class BoundedBuffer:
    def __init__(self, size):
        self.items, self.size = [], size
        self.cond = threading.Condition()

    def put(self, item):
        with self.cond:
            while len(self.items) >= self.size:
                self.cond.wait()
            self.items.append(item)
            self.cond.notify_all()

    def get(self):
        with self.cond:
            while not self.items:
                self.cond.wait()
            item = self.items.pop(0)
            self.cond.notify_all()
            return item


def run(producers, consumers, per_producer, size):
    buf, got, lock = BoundedBuffer(size), [], threading.Lock()

    def produce(p):
        for i in range(per_producer):
            spin(p * 1000 + i, 30)
            buf.put(p * 100000 + i)

    def consume(n):
        for _ in range(n):
            item = buf.get()
            with lock:
                got.append(item)

    total = producers * per_producer
    share = [total // consumers + (1 if c < total % consumers else 0) for c in range(consumers)]
    ts = [threading.Thread(target=produce, args=(p,)) for p in range(producers)]
    ts += [threading.Thread(target=consume, args=(share[c],)) for c in range(consumers)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return got


class ConditionTest(unittest.TestCase):
    def test_one_producer_one_consumer_keeps_order(self):
        got = run(1, 1, 3000, 4)
        self.assertEqual(got, list(range(3000)))

    def test_many_producers_many_consumers_no_loss(self):
        got = run(4, 3, 800, 8)
        self.assertEqual(sorted(got), sorted(p * 100000 + i for p in range(4) for i in range(800)))

    def test_buffer_of_one(self):
        got = run(2, 2, 600, 1)
        self.assertEqual(len(got), 1200)
        self.assertEqual(len(set(got)), 1200)


if __name__ == "__main__":
    unittest.main()
