"""Condition-variable hand-off between threads: communication while running is not distributable.

expect: NOT_ELIGIBLE not_runnable
"""

import threading

cond = threading.Condition()
box = []


def producer():
    for i in range(100):
        with cond:
            box.append(i)
            cond.notify()


def consumer():
    taken = 0
    while taken < 100:
        with cond:
            while not box:
                cond.wait()
            box.pop(0)
            taken += 1


ts = [threading.Thread(target=producer), threading.Thread(target=consumer)]
for t in ts:
    t.start()
for t in ts:
    t.join()
print("done")
