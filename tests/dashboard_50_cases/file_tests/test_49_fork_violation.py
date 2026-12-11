"""os.fork: creating processes outside multiprocessing is a security violation; nothing runs.

expect: VIOLATION rejected
"""

import os

pid = os.fork()
if pid == 0:
    os._exit(0)
os.waitpid(pid, 0)
print("forked")
