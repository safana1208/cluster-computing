"""Thread pool (submit + result): count primes in 16 ranges, one future per range."""

import math
from concurrent.futures import ThreadPoolExecutor


def count_primes(lo, hi):
    found = 0
    for n in range(max(lo, 2), hi):
        if all(n % d for d in range(2, math.isqrt(n) + 1)):
            found += 1
    return found


ranges = [(i * 25000, (i + 1) * 25000) for i in range(16)]
with ThreadPoolExecutor(max_workers=4) as pool:
    futures = [pool.submit(count_primes, lo, hi) for lo, hi in ranges]
    counts = [f.result() for f in futures]
print("per range:", counts)
print("primes below 400000:", sum(counts))
