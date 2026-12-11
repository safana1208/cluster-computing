"""Floating-point reduction in a thread pool: validated with a floating-point tolerance.

expect: ELIGIBLE passed
"""

import math
from concurrent.futures import ThreadPoolExecutor


def partial(k):
    return sum(math.sin(i) / (i + 1) for i in range(k * 40000, (k + 1) * 40000))


with ThreadPoolExecutor(max_workers=8) as pool:
    parts = list(pool.map(partial, range(24)))
print(round(sum(parts), 9))
