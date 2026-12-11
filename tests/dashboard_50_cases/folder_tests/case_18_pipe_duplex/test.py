"""multiprocessing.Pipe: request/response between a parent and a child process over a duplex pipe.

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


def echo_server(conn):
    while True:
        msg = conn.recv()
        if msg is None:
            break
        conn.send(spin(msg, 200).hex()[:8])
    conn.close()


class PipeTest(unittest.TestCase):
    def test_request_response(self):
        parent, child = mp.Pipe()
        p = mp.Process(target=echo_server, args=(child,))
        p.start()
        replies = []
        for i in range(300):
            parent.send(i)
            replies.append(parent.recv())
        parent.send(None)
        p.join(timeout=60)
        self.assertEqual(replies, [spin(i, 200).hex()[:8] for i in range(300)])

    def test_one_way_pipe(self):
        reader, writer = mp.Pipe(duplex=False)
        writer.send({"a": [1, 2, 3]})
        spin(0, 60000)
        self.assertEqual(reader.recv(), {"a": [1, 2, 3]})

    def test_poll_with_timeout(self):
        a, b = mp.Pipe()
        spin(1, 60000)
        self.assertFalse(a.poll(0.05))
        b.send("x")
        self.assertTrue(a.poll(1))


if __name__ == "__main__":
    unittest.main()
