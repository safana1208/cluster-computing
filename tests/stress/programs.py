"""Concurrent programs submitted to the Master Node by the stress tests (tests/stress/).

Each entry is a complete Python program as a user would submit it. Expectations come from the
documented cluster-eligibility rules in master/eligibility.py (SRS 5.3.2):

* supported: threading.Thread + join (Pattern A), ThreadPoolExecutor.map / submit + result()
  (Patterns B/C), threading.Lock / RLock only as ``with lock:`` around one accumulator update;
* not converted (NOT_ELIGIBLE, never executed): multiprocessing, ProcessPoolExecutor, asyncio, queue,
  Semaphore, BoundedSemaphore, Barrier, Condition, Event, threading.local, Timer, daemon threads,
  Thread subclasses, threads without join(), explicit acquire()/release(), as_completed / callbacks.
"""

from __future__ import annotations

# --------------------------------------------------------------------------- distributable (GO)
THREADS_LOCK_LIST = '''\
import hashlib
import threading

found = []
lock = threading.Lock()


def scan(part):
    for w in part:
        h = hashlib.sha256(w.encode()).hexdigest()
        if h.startswith("0"):
            with lock:
                found.append((w, h[:8]))


words = [f"pw{i:05d}" for i in range(24000)]
parts = [words[i::16] for i in range(16)]
threads = [threading.Thread(target=scan, args=(p,)) for p in parts]
for t in threads:
    t.start()
for t in threads:
    t.join()
print(len(found))
print(sorted(found)[:3])
'''

EXECUTOR_MAP = '''\
import hashlib
from concurrent.futures import ThreadPoolExecutor


def digest(n):
    h = str(n)
    for _ in range(200):
        h = hashlib.md5(h.encode()).hexdigest()
    return h[:10]


with ThreadPoolExecutor(max_workers=16) as pool:
    out = list(pool.map(digest, range(3000)))
print(len(out), out[0], out[1499], out[-1])
'''

EXECUTOR_SUBMIT = '''\
import math
from concurrent.futures import ThreadPoolExecutor


def primes_in(lo, hi):
    count = 0
    for n in range(max(lo, 2), hi):
        if all(n % d for d in range(2, math.isqrt(n) + 1)):
            count += 1
    return count


bounds = [(i * 25000, (i + 1) * 25000) for i in range(12)]
with ThreadPoolExecutor(max_workers=4) as pool:
    futures = [pool.submit(primes_in, lo, hi) for lo, hi in bounds]
    counts = [f.result() for f in futures]
print(counts)
print(sum(counts))
'''

RLOCK_ACCUMULATOR = '''\
import threading

results = []
guard = threading.RLock()


def square_sum(lo, hi):
    total = sum(i * i for i in range(lo, hi))
    with guard:
        results.append(total)


threads = [threading.Thread(target=square_sum, args=(i * 50000, (i + 1) * 50000)) for i in range(8)]
for t in threads:
    t.start()
for t in threads:
    t.join()
print(sorted(results))
print(sum(results))
'''

FLOAT_REDUCTION = '''\
import math
from concurrent.futures import ThreadPoolExecutor


def partial(k):
    return sum(math.sin(i) / (i + 1) for i in range(k * 20000, (k + 1) * 20000))


with ThreadPoolExecutor(max_workers=8) as pool:
    parts = list(pool.map(partial, range(24)))
print(round(sum(parts), 12))
print(len(parts))
'''

FANOUT_64 = '''\
import hashlib
import threading

digests = []
lock = threading.Lock()


def work(seed):
    h = str(seed)
    for _ in range(3000):
        h = hashlib.sha1(h.encode()).hexdigest()
    with lock:
        digests.append(h[:12])


threads = [threading.Thread(target=work, args=(i,)) for i in range(64)]
for t in threads:
    t.start()
for t in threads:
    t.join()
print(len(digests))
print(sorted(digests)[0], sorted(digests)[-1])
'''

# --------------------------------------------------------------------------- not eligible (thread sync)
NOT_ELIGIBLE_SYNC = {
    "semaphore": '''\
import threading

sem = threading.Semaphore(2)
out = []
lock = threading.Lock()


def work(i):
    with sem:
        with lock:
            out.append(i * i)


ts = [threading.Thread(target=work, args=(i,)) for i in range(8)]
for t in ts:
    t.start()
for t in ts:
    t.join()
print(sorted(out))
''',
    "barrier": '''\
import threading

barrier = threading.Barrier(4)
out = []
lock = threading.Lock()


def phase(i):
    barrier.wait()
    with lock:
        out.append(i)


ts = [threading.Thread(target=phase, args=(i,)) for i in range(4)]
for t in ts:
    t.start()
for t in ts:
    t.join()
print(sorted(out))
''',
    "condition": '''\
import threading

cond = threading.Condition()
items = []


def producer():
    for i in range(50):
        with cond:
            items.append(i)
            cond.notify()


def consumer():
    seen = 0
    while seen < 50:
        with cond:
            while not items:
                cond.wait()
            items.pop(0)
            seen += 1


ts = [threading.Thread(target=producer), threading.Thread(target=consumer)]
for t in ts:
    t.start()
for t in ts:
    t.join()
print("done")
''',
    "event": '''\
import threading

ready = threading.Event()
out = []


def waiter():
    ready.wait()
    out.append("go")


t = threading.Thread(target=waiter)
t.start()
ready.set()
t.join()
print(out)
''',
    "explicit_acquire_release": '''\
import threading

lock = threading.Lock()
total = []


def add(i):
    lock.acquire()
    total.append(i)
    lock.release()


ts = [threading.Thread(target=add, args=(i,)) for i in range(10)]
for t in ts:
    t.start()
for t in ts:
    t.join()
print(sum(total))
''',
    "lock_guards_two_statements": '''\
import threading

lock = threading.Lock()
a = []
b = []


def work(i):
    with lock:
        a.append(i)
        b.append(-i)


ts = [threading.Thread(target=work, args=(i,)) for i in range(10)]
for t in ts:
    t.start()
for t in ts:
    t.join()
print(sum(a), sum(b))
''',
    "nested_locks_deadlock_prone": '''\
import threading

lock_a = threading.Lock()
lock_b = threading.Lock()
out = []


def forward(i):
    with lock_a:
        with lock_b:
            out.append(i)


def backward(i):
    with lock_b:
        with lock_a:
            out.append(-i)


ts = [threading.Thread(target=forward if i % 2 else backward, args=(i,)) for i in range(8)]
for t in ts:
    t.start()
for t in ts:
    t.join()
print(len(out))
''',
    "daemon_thread": '''\
import threading

out = []


def work():
    out.append(1)


t = threading.Thread(target=work, daemon=True)
t.start()
t.join()
print(out)
''',
    "thread_subclass": '''\
import threading


class Worker(threading.Thread):
    def __init__(self, n):
        super().__init__()
        self.n = n
        self.result = None

    def run(self):
        self.result = sum(range(self.n))


ws = [Worker(i * 1000) for i in range(4)]
for w in ws:
    w.start()
for w in ws:
    w.join()
print([w.result for w in ws])
''',
    "thread_without_join": '''\
import threading

out = []
lock = threading.Lock()


def work(i):
    with lock:
        out.append(i)


for i in range(4):
    threading.Thread(target=work, args=(i,)).start()
print("started")
''',
}

# --------------------------------------------------------------------------- not eligible (processes / async)
NOT_ELIGIBLE_PROCESS = {
    "multiprocessing_pool": '''\
from multiprocessing import Pool


def square(x):
    return x * x


if __name__ == "__main__":
    with Pool(4) as pool:
        print(sum(pool.map(square, range(1000))))
''',
    "multiprocessing_process_queue_ipc": '''\
import multiprocessing as mp


def producer(q, n):
    for i in range(n):
        q.put(i)
    q.put(None)


if __name__ == "__main__":
    q = mp.Queue()
    p = mp.Process(target=producer, args=(q, 100))
    p.start()
    total = 0
    while (item := q.get()) is not None:
        total += item
    p.join()
    print(total)
''',
    "process_pool_executor": '''\
from concurrent.futures import ProcessPoolExecutor


def cube(x):
    return x ** 3


if __name__ == "__main__":
    with ProcessPoolExecutor(max_workers=4) as ex:
        print(sum(ex.map(cube, range(500))))
''',
    "multiprocessing_shared_value_lock": '''\
from multiprocessing import Lock, Process, Value


def bump(counter, lock, n):
    for _ in range(n):
        with lock:
            counter.value += 1


if __name__ == "__main__":
    counter, lock = Value("i", 0), Lock()
    procs = [Process(target=bump, args=(counter, lock, 1000)) for _ in range(4)]
    for p in procs:
        p.start()
    for p in procs:
        p.join()
    print(counter.value)
''',
    "asyncio_gather": '''\
import asyncio


async def work(i):
    await asyncio.sleep(0)
    return i * 2


async def main():
    return await asyncio.gather(*(work(i) for i in range(10)))


print(sum(asyncio.run(main())))
''',
}

AS_COMPLETED = '''\
from concurrent.futures import ThreadPoolExecutor, as_completed


def work(i):
    return i * i


with ThreadPoolExecutor(max_workers=4) as pool:
    futures = [pool.submit(work, i) for i in range(20)]
    total = sum(f.result() for f in as_completed(futures))
print(total)
'''

# --------------------------------------------------------------------------- race condition guard
RACY_GLOBAL_COUNTER = '''\
import threading

counter = 0


def work(n):
    global counter
    for _ in range(n):
        counter += 1


threads = [threading.Thread(target=work, args=(20000,)) for _ in range(8)]
for t in threads:
    t.start()
for t in threads:
    t.join()
print(counter)
'''

# --------------------------------------------------------------------------- child processes (security policy)
SUBPROCESS_IN_THREAD = '''\
import subprocess
import threading

out = []


def run(cmd):
    out.append(subprocess.run(cmd, shell=True, capture_output=True).stdout)


t = threading.Thread(target=run, args=("id",))
t.start()
t.join()
print(out)
'''

OS_FORK = '''\
import os

pid = os.fork()
if pid == 0:
    os._exit(0)
os.waitpid(pid, 0)
print("forked")
'''

# --------------------------------------------------------------------------- fault programs
HANGS_FOREVER = '''\
from concurrent.futures import ThreadPoolExecutor


def spin(i):
    while True:
        i += 1


with ThreadPoolExecutor(max_workers=4) as pool:
    print(list(pool.map(spin, range(8))))
'''

FAILS_AT_ITEM_777 = '''\
from concurrent.futures import ThreadPoolExecutor


def check(i):
    if i == 777:
        raise ValueError(f"bad item {i}")
    return i % 7


with ThreadPoolExecutor(max_workers=8) as pool:
    print(sum(pool.map(check, range(2000))))
'''

# The block is held while it is hashed (~1 s): the RSS limit is sampled every 100 ms, so an allocation that
# lives for less than one sample can slip through (known limitation; the RLIMIT_AS backstop is 8x the limit).
MEMORY_HOG = '''\
import hashlib
from concurrent.futures import ThreadPoolExecutor


def hog(i):
    block = b"x" * (400 * 1024 * 1024)
    return len(hashlib.sha256(block).hexdigest()) + i


with ThreadPoolExecutor(max_workers=2) as pool:
    print(sum(pool.map(hog, range(4))))
'''


def small_sum(seed: int) -> str:
    """A tiny eligible program with a seed-dependent result (back-to-back run tests)."""
    return f'''\
total = 0
for i in range({seed} * 1000, {seed} * 1000 + 50000):
    total += i % 97
print("seed {seed}:", total)
'''
