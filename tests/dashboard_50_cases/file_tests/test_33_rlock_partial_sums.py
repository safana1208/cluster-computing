"""Thread group + RLock: each thread adds a partial sum under a re-entrant lock.

expect: ELIGIBLE passed
"""

import threading

results = []
guard = threading.RLock()


def square_sum(lo, hi):
    total = 0
    for i in range(lo, hi):
        total += i * i % 7919
    with guard:
        results.append(total)


threads = [threading.Thread(target=square_sum, args=(i * 300000, (i + 1) * 300000)) for i in range(8)]
for t in threads:
    t.start()
for t in threads:
    t.join()
print(sorted(results), sum(results))
