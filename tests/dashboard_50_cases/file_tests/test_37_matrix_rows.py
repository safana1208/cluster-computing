"""List collect: each row of a matrix product is computed independently.

expect: ELIGIBLE passed
"""

n = 160
a = [[(i * j) % 7 for j in range(n)] for i in range(n)]
b = [[(i + j) % 5 for j in range(n)] for i in range(n)]
rows = []
for i in range(n):
    rows.append([sum(a[i][k] * b[k][j] for k in range(n)) for j in range(n)])
print(len(rows), sum(map(sum, rows)))
