"""Threads + re-entrant lock: each bank branch computes its daily total and records it under an RLock."""

import threading

totals = []
ledger_lock = threading.RLock()


def branch_total(branch):
    total = 0
    for tx in range(branch * 150000, (branch + 1) * 150000):
        total += (tx * 7919) % 1000
    with ledger_lock:
        totals.append((branch, total))


branches = [threading.Thread(target=branch_total, args=(b,)) for b in range(10)]
for t in branches:
    t.start()
for t in branches:
    t.join()
print(sorted(totals))
print("bank total:", sum(t for _, t in totals))
