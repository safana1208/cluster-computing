"""threading.local: per-thread state is isolated, while shared state needs a lock.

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


class ThreadLocalTest(unittest.TestCase):
    def test_each_thread_sees_its_own_value(self):
        local = threading.local()
        seen, lock = {}, threading.Lock()

        def worker(i):
            local.value = i
            spin(i, 4000)                     # other threads run meanwhile
            with lock:
                seen[i] = local.value

        ts = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(seen, {i: i for i in range(20)})

    def test_main_thread_value_is_untouched(self):
        local = threading.local()
        local.value = "main"
        t = threading.Thread(target=lambda: setattr(local, "value", "worker"))
        t.start()
        t.join()
        spin(1, 60000)
        self.assertEqual(local.value, "main")

    def test_new_thread_starts_without_attributes(self):
        local = threading.local()
        local.value = 1
        found = []
        t = threading.Thread(target=lambda: found.append(hasattr(local, "value")))
        t.start()
        t.join()
        spin(2, 60000)
        self.assertEqual(found, [False])


if __name__ == "__main__":
    unittest.main()
