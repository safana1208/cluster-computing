"""Set collect: distinct values of a hash function (union of per-chunk sets).

expect: ELIGIBLE passed
"""

import hashlib

seen = set()
for i in range(150000):
    seen.add(hashlib.md5(str(i).encode()).hexdigest()[:4])
print(len(seen))
assert len(seen) <= 65536
