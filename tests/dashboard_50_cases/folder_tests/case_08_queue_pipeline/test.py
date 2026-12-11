"""queue.Queue: a 3-stage pipeline (read -> hash -> count) fed from a data file in this folder.

expect: TEST_SUITE passed
"""

import hashlib
import queue
import threading
import unittest


def spin(seed, rounds):
    """CPU work, so every test takes measurable time (and the distributed run has something to win)."""
    h = str(seed).encode()
    for _ in range(rounds):
        h = hashlib.sha256(h).digest()
    return h


def pipeline(words, workers):
    q_in, q_out = queue.Queue(maxsize=32), queue.Queue()

    def hasher():
        while (w := q_in.get()) is not None:
            q_out.put(hashlib.sha256(spin(w, 40)).hexdigest()[:4])
        q_out.put(None)

    ts = [threading.Thread(target=hasher) for _ in range(workers)]
    for t in ts:
        t.start()
    for w in words:
        q_in.put(w)
    for _ in ts:
        q_in.put(None)
    out, finished = [], 0
    while finished < workers:
        item = q_out.get()
        if item is None:
            finished += 1
        else:
            out.append(item)
    for t in ts:
        t.join()
    return out


class QueuePipelineTest(unittest.TestCase):
    def setUp(self):
        with open("words.txt", encoding="utf-8") as fh:      # input file uploaded with this folder
            self.words = fh.read().split()

    def test_input_file_is_available(self):
        self.assertEqual(len(self.words), 400)

    def test_pipeline_with_4_workers_matches_sequential(self):
        expected = sorted(hashlib.sha256(spin(w, 40)).hexdigest()[:4] for w in self.words)
        self.assertEqual(sorted(pipeline(self.words, 4)), expected)

    def test_pipeline_with_1_worker_keeps_order(self):
        expected = [hashlib.sha256(spin(w, 40)).hexdigest()[:4] for w in self.words]
        self.assertEqual(pipeline(self.words, 1), expected)


if __name__ == "__main__":
    unittest.main()
