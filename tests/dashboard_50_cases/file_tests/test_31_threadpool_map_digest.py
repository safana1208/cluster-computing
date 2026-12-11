"""ThreadPoolExecutor.map over 4,000 items (Pattern B): results in submission order.

expect: ELIGIBLE passed
"""

import hashlib
from concurrent.futures import ThreadPoolExecutor


def digest(n):
    h = str(n)
    for _ in range(300):
        h = hashlib.md5(h.encode()).hexdigest()
    return h[:8]


with ThreadPoolExecutor(max_workers=8) as pool:
    out = list(pool.map(digest, range(4000)))
print(len(out), out[0], out[-1])
