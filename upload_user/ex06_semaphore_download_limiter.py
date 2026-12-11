"""Semaphore: a downloader allows at most 3 simultaneous downloads.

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


class Downloader:
    def __init__(self, limit):
        self.slots = threading.Semaphore(limit)
        self.lock = threading.Lock()
        self.active = 0
        self.peak = 0
        self.done = []

    def download(self, url_id):
        with self.slots:
            with self.lock:
                self.active += 1
                self.peak = max(self.peak, self.active)
            data = work(url_id, 4000)
            with self.lock:
                self.active -= 1
                self.done.append(data)


class SemaphoreDownloadTest(unittest.TestCase):
    def run_downloads(self, limit, count):
        d = Downloader(limit)
        ts = [threading.Thread(target=d.download, args=(i,)) for i in range(count)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        return d

    def test_never_more_than_3_at_once(self):
        d = self.run_downloads(3, 15)
        self.assertLessEqual(d.peak, 3)
        self.assertEqual(len(d.done), 15)

    def test_limit_of_one_serializes(self):
        d = self.run_downloads(1, 8)
        self.assertEqual(d.peak, 1)

    def test_all_slots_returned(self):
        d = self.run_downloads(4, 12)
        self.assertEqual(d.active, 0)
        self.assertTrue(all(d.slots.acquire(blocking=False) for _ in range(4)))


if __name__ == "__main__":
    unittest.main()
