"""Barrier between threads: threads that wait for each other cannot be split into tasks.

expect: NOT_ELIGIBLE not_runnable
"""

import threading

barrier = threading.Barrier(4)
log = []
lock = threading.Lock()


def phase(i):
    for p in range(3):
        with lock:
            log.append(p)
        barrier.wait()


ts = [threading.Thread(target=phase, args=(i,)) for i in range(4)]
for t in ts:
    t.start()
for t in ts:
    t.join()
print(log == sorted(log))
