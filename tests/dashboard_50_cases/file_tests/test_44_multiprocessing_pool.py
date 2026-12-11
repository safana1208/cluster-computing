"""multiprocessing.Pool in a plain script: process-based concurrency is not converted (use a test suite instead).

expect: NOT_ELIGIBLE not_runnable
"""

from multiprocessing import Pool


def square(x):
    return x * x


if __name__ == "__main__":
    with Pool(4) as pool:
        print(sum(pool.map(square, range(10000))))
