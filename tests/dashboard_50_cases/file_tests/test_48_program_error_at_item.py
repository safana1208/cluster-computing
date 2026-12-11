"""Deterministic program error: item 4321 raises ValueError; the run fails with the exact line and is not retried.

expect: ELIGIBLE failed
"""

from concurrent.futures import ThreadPoolExecutor


def check(i):
    if i == 4321:
        raise ValueError(f"corrupt record {i}")
    return i % 7


with ThreadPoolExecutor(max_workers=8) as pool:
    print(sum(pool.map(check, range(10000))))
