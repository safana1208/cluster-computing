"""Threads + mutex: 12 threads scan ID ranges and append matches to a shared list under a Lock."""

import hashlib
import threading

matches = []
mutex = threading.Lock()


def scan(start, stop):
    for i in range(start, stop):
        h = str(i)
        for _ in range(30):
            h = hashlib.sha256(h.encode()).hexdigest()
        if h.endswith("000"):
            with mutex:
                matches.append(i)


threads = [threading.Thread(target=scan, args=(k * 2000, (k + 1) * 2000)) for k in range(12)]
for t in threads:
    t.start()
for t in threads:
    t.join()
print("matches:", len(matches))
print("first:", sorted(matches)[:5])
