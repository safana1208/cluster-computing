"""ThreadPoolExecutor.submit + result() (Pattern C): prime counts per range.

expect: ELIGIBLE passed
"""

import math
from concurrent.futures import ThreadPoolExecutor


def primes_in(lo, hi):
    c = 0
    for n in range(max(lo, 2), hi):
        if all(n % d for d in range(2, math.isqrt(n) + 1)):
            c += 1
    return c


bounds = [(i * 30000, (i + 1) * 30000) for i in range(12)]
with ThreadPoolExecutor(max_workers=4) as pool:
    futures = [pool.submit(primes_in, lo, hi) for lo, hi in bounds]
    counts = [f.result() for f in futures]
print(counts, sum(counts))
