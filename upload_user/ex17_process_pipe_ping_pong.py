"""Pipe between processes: a parent and a child process play ping-pong over a duplex Pipe.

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


def ponger(conn):
    while (msg := conn.recv()) != "stop":
        conn.send(("pong", msg[1] + 1, work(msg[1], 100)[:4]))
    conn.close()


class PipePingPongTest(unittest.TestCase):
    def test_500_round_trips(self):
        parent, child = mp.Pipe()
        p = mp.Process(target=ponger, args=(child,))
        p.start()
        n = 0
        for _ in range(500):
            parent.send(("ping", n))
            kind, n, _ = parent.recv()
            self.assertEqual(kind, "pong")
        parent.send("stop")
        p.join(timeout=60)
        self.assertEqual(n, 500)

    def test_child_closing_raises_eof(self):
        parent, child = mp.Pipe()
        p = mp.Process(target=ponger, args=(child,))
        p.start()
        parent.send("stop")
        p.join(timeout=60)
        child.close()
        work(0, 30000)
        with self.assertRaises(EOFError):
            parent.recv()


if __name__ == "__main__":
    unittest.main()
