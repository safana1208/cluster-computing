"""Child process with a shell from a worker thread: screened as malicious, deleted, never executed.

expect: MALICIOUS blocked
"""

import subprocess
import threading

out = []


def run(cmd):
    out.append(subprocess.run(cmd, shell=True, capture_output=True).stdout)


t = threading.Thread(target=run, args=("id",))
t.start()
t.join()
print(out)
