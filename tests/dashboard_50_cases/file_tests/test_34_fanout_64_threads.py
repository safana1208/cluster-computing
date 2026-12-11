"""Fan-out: 64 threads, one task each on the cluster.

expect: ELIGIBLE passed
"""

import hashlib
import threading

digests = []
lock = threading.Lock()


def work(seed):
    h = str(seed)
    for _ in range(6000):
        h = hashlib.sha1(h.encode()).hexdigest()
    with lock:
        digests.append(h[:12])


threads = [threading.Thread(target=work, args=(i,)) for i in range(64)]
for t in threads:
    t.start()
for t in threads:
    t.join()
print(len(digests), sorted(digests)[0])
