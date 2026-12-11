"""First match: search for the first input whose stretched hash has a given prefix (early termination).

expect: ELIGIBLE passed
"""

import hashlib

target = None
for i in range(200000):
    h = str(i)
    for _ in range(25):
        h = hashlib.sha256(h.encode()).hexdigest()
    if h.startswith("00000"):
        target = i
        break
print("first match:", target)
assert target is not None
