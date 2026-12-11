"""Processes + Queue IPC: producer and consumer processes exchange 2,000 messages.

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


def producer(q, start, count):
    for i in range(start, start + count):
        q.put(i)
    q.put(None)


def summer(q_in, q_out, producers):
    total, done = 0, 0
    while done < producers:
        item = q_in.get()
        if item is None:
            done += 1
        else:
            spin(item, 20)
            total += item
    q_out.put(total)


class ProcessQueueTest(unittest.TestCase):
    def test_two_producers_one_consumer(self):
        q, out = mp.Queue(), mp.Queue()
        ps = [mp.Process(target=producer, args=(q, 0, 1000)), mp.Process(target=producer, args=(q, 1000, 1000))]
        c = mp.Process(target=summer, args=(q, out, 2))
        for p in ps + [c]:
            p.start()
        total = out.get(timeout=60)
        for p in ps + [c]:
            p.join(timeout=60)
        self.assertEqual(total, sum(range(2000)))
        self.assertTrue(all(p.exitcode == 0 for p in ps + [c]))

    def test_queue_preserves_fifo_order_from_one_producer(self):
        q = mp.Queue()
        p = mp.Process(target=producer, args=(q, 0, 500))
        p.start()
        got = []
        while (item := q.get(timeout=60)) is not None:
            got.append(item)
        p.join(timeout=60)
        spin(0, 50000)
        self.assertEqual(got, list(range(500)))

    def test_joinable_queue_task_done(self):
        q = mp.JoinableQueue()
        for i in range(50):
            q.put(i)
        for _ in range(50):
            q.get()
            q.task_done()
        q.join()                                   # returns only when every item was marked done
        spin(1, 50000)
        self.assertTrue(q.empty())


if __name__ == "__main__":
    unittest.main()
