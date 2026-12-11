"""Semaphore around worker threads: the cluster cannot keep the limit, so it is not executed.

expect: NOT_ELIGIBLE not_runnable
"""

import threading

sem = threading.Semaphore(3)
out = []
lock = threading.Lock()


def work(i):
    with sem:
        with lock:
            out.append(i * i)


ts = [threading.Thread(target=work, args=(i,)) for i in range(12)]
for t in ts:
    t.start()
for t in ts:
    t.join()
print(sum(out))
