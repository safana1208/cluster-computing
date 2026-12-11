"""Monte Carlo estimate of pi with a per-sample linear congruential generator (sum accumulator).

expect: ELIGIBLE passed
"""

inside = 0
for i in range(1500000):
    a = (i * 1103515245 + 12345) % 2147483648
    b = (a * 1103515245 + 12345) % 2147483648
    x, y = a / 2147483648, b / 2147483648
    if x * x + y * y <= 1.0:
        inside += 1
print("pi ~", 4 * inside / 1500000)
assert 3.0 < 4 * inside / 1500000 < 3.3
