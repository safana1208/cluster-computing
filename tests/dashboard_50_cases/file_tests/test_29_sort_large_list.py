"""Two-phase sort: Worker Nodes sort chunks, the Master merges them.

expect: ELIGIBLE passed
"""

values = [(i * 2654435761 + 12345) % 1000003 for i in range(400000)]   # index-based: no carried state
ordered = sorted(values)
print(len(ordered), ordered[0], ordered[-1])
assert all(ordered[i] <= ordered[i + 1] for i in range(len(ordered) - 1))
