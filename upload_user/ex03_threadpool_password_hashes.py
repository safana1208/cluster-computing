"""Thread pool (map): stretch 3,000 passwords with repeated hashing; results stay in input order."""

import hashlib
from concurrent.futures import ThreadPoolExecutor


def stretch(password):
    h = password
    for _ in range(250):
        h = hashlib.sha256(h.encode()).hexdigest()
    return h[:16]


passwords = [f"user{i:04d}-secret" for i in range(3000)]
with ThreadPoolExecutor(max_workers=8) as pool:
    hashes = list(pool.map(stretch, passwords))
print(len(hashes), hashes[0], hashes[-1])
