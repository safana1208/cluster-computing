"""Thread group + mutex: 16 threads append to a shared list under a Lock (Pattern A).

expect: ELIGIBLE passed
"""

import hashlib
import threading

found = []
lock = threading.Lock()


def scan(part):
    for w in part:
        h = w
        for _ in range(40):
            h = hashlib.sha256(h.encode()).hexdigest()
        if h.startswith("00"):
            with lock:
                found.append(w)


words = [f"pw{i:05d}" for i in range(20000)]
parts = [words[i::16] for i in range(16)]
threads = [threading.Thread(target=scan, args=(p,)) for p in parts]
for t in threads:
    t.start()
for t in threads:
    t.join()
print(len(found), sorted(found)[:3])
