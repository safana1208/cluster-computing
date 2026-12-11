"""Process pipeline: stage processes connected by multiprocessing Queues (parse -> transform -> collect).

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


def stage_square(q_in, q_out):
    while (x := q_in.get()) is not None:
        q_out.put(x * x)
    q_out.put(None)


def stage_hash(q_in, q_out):
    while (x := q_in.get()) is not None:
        q_out.put(work(x, 50)[:6])
    q_out.put(None)


class ProcessPipelineTest(unittest.TestCase):
    def test_two_stage_pipeline(self):
        a, b, c = mp.Queue(), mp.Queue(), mp.Queue()
        procs = [mp.Process(target=stage_square, args=(a, b)), mp.Process(target=stage_hash, args=(b, c))]
        for p in procs:
            p.start()
        for x in range(300):
            a.put(x)
        a.put(None)
        out = []
        while (item := c.get(timeout=60)) is not None:
            out.append(item)
        for p in procs:
            p.join(timeout=60)
        self.assertEqual(out, [work(x * x, 50)[:6] for x in range(300)])
        self.assertTrue(all(p.exitcode == 0 for p in procs))

    def test_empty_input(self):
        a, b = mp.Queue(), mp.Queue()
        p = mp.Process(target=stage_square, args=(a, b))
        p.start()
        a.put(None)
        self.assertIsNone(b.get(timeout=60))
        p.join(timeout=60)
        work(0, 30000)


if __name__ == "__main__":
    unittest.main()
