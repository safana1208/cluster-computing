"""Condition variable: a bounded buffer where producers wait when full and consumers wait when empty.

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


class Buffer:
    def __init__(self, capacity):
        self.items = []
        self.capacity = capacity
        self.cond = threading.Condition()

    def put(self, x):
        with self.cond:
            self.cond.wait_for(lambda: len(self.items) < self.capacity)
            self.items.append(x)
            self.cond.notify_all()

    def take(self):
        with self.cond:
            self.cond.wait_for(lambda: self.items)
            x = self.items.pop(0)
            self.cond.notify_all()
            return x


class ConditionBufferTest(unittest.TestCase):
    def transfer(self, producers, consumers, each, capacity):
        buf, out, lock = Buffer(capacity), [], threading.Lock()
        total = producers * each

        def produce(p):
            for i in range(each):
                work(i, 40)
                buf.put((p, i))

        def consume(n):
            for _ in range(n):
                item = buf.take()
                with lock:
                    out.append(item)

        shares = [total // consumers + (c < total % consumers) for c in range(consumers)]
        ts = [threading.Thread(target=produce, args=(p,)) for p in range(producers)]
        ts += [threading.Thread(target=consume, args=(s,)) for s in shares]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        return out

    def test_single_pair_keeps_order(self):
        out = self.transfer(1, 1, 1500, 3)
        self.assertEqual(out, [(0, i) for i in range(1500)])

    def test_many_producers_and_consumers(self):
        out = self.transfer(3, 4, 500, 5)
        self.assertEqual(sorted(out), sorted((p, i) for p in range(3) for i in range(500)))

    def test_capacity_one(self):
        out = self.transfer(2, 2, 400, 1)
        self.assertEqual(len(set(out)), 800)


if __name__ == "__main__":
    unittest.main()
