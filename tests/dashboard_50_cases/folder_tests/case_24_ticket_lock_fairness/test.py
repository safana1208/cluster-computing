"""Fairness: a ticket lock serves threads strictly in arrival order (no starvation).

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


class TicketLock:
    def __init__(self):
        self.cond = threading.Condition()
        self.next_ticket = 0
        self.serving = 0

    def acquire(self):
        with self.cond:
            ticket = self.next_ticket
            self.next_ticket += 1
            while self.serving != ticket:
                self.cond.wait()
            return ticket

    def release(self):
        with self.cond:
            self.serving += 1
            self.cond.notify_all()


class TicketLockTest(unittest.TestCase):
    def test_served_in_ticket_order(self):
        lock, order = TicketLock(), []

        def worker(i):
            for j in range(120):
                ticket = lock.acquire()
                order.append(ticket)
                spin(i + j, 15)
                lock.release()

        ts = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(order, list(range(960)))

    def test_every_thread_gets_its_turns(self):
        lock, counts, guard = TicketLock(), {}, threading.Lock()

        def worker(i):
            for _ in range(150):
                lock.acquire()
                spin(i, 10)
                with guard:
                    counts[i] = counts.get(i, 0) + 1
                lock.release()

        ts = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(counts, {i: 150 for i in range(6)})


if __name__ == "__main__":
    unittest.main()
