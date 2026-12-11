"""Keyed counter: word frequencies over generated text (dict counter template).

expect: ELIGIBLE passed
"""

import hashlib

words = [hashlib.md5(str(i % 997).encode()).hexdigest()[:3] for i in range(60000)]
counts = {}
for w in words:
    h = w
    for _ in range(30):
        h = hashlib.md5(h.encode()).hexdigest()
    counts[w] = counts.get(w, 0) + 1
print(len(counts), sum(counts.values()))
assert sum(counts.values()) == 60000
