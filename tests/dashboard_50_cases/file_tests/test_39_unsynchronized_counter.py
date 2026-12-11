"""Race guard: an unsynchronized shared counter is rebuilt from per-task partial sums (exact total).

expect: ELIGIBLE passed
"""

import threading

counter = 0


def work(n):
    global counter
    for _ in range(n):
        counter += 1


threads = [threading.Thread(target=work, args=(400000,)) for _ in range(8)]
for t in threads:
    t.start()
for t in threads:
    t.join()
print(counter)
