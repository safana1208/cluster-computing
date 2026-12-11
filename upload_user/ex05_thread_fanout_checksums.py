"""Fan-out: 32 threads each compute a file-like checksum; a mutex guards the shared results list."""

import hashlib
import threading

checksums = []
guard = threading.Lock()


def checksum(block_id):
    data = str(block_id)
    for _ in range(5000):
        data = hashlib.md5(data.encode()).hexdigest()
    with guard:
        checksums.append((block_id, data[:10]))


workers = [threading.Thread(target=checksum, args=(i,)) for i in range(32)]
for w in workers:
    w.start()
for w in workers:
    w.join()
print(len(checksums), sorted(checksums)[:2])
