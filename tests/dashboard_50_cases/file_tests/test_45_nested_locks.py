"""Nested locks taken in opposite orders (deadlock-prone): rejected before anything runs.

expect: NOT_ELIGIBLE not_runnable
"""

import threading

a = threading.Lock()
b = threading.Lock()
out = []


def forward(i):
    with a:
        with b:
            out.append(i)


def backward(i):
    with b:
        with a:
            out.append(-i)


ts = [threading.Thread(target=forward if i % 2 else backward, args=(i,)) for i in range(8)]
for t in ts:
    t.start()
for t in ts:
    t.join()
print(len(out))
