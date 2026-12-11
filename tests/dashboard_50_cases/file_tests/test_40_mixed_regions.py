"""Partially eligible: a parallel sum, then a loop with a carried dependency that stays sequential.

expect: PARTIALLY_ELIGIBLE passed
"""

total = 0
for i in range(2000000):
    total += (i * i) % 97
print("sum:", total)

x = 1
for i in range(300000):
    x = (x * 31 + i) % 1000003      # each step needs the previous one: not parallelizable
print("chain:", x)
