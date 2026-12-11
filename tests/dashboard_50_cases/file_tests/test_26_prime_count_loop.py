"""Sum accumulator over a range: count primes below 400,000 (for-loop, Sum / counter template).

expect: ELIGIBLE passed
"""

import math

count = 0
for n in range(2, 400000):
    if all(n % d for d in range(2, math.isqrt(n) + 1)):
        count += 1
print("primes below 400000:", count)
assert count == 33860
