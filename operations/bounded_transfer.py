"""Bounded output from a trusted, fixed-argv operator subprocess.

The child is not a sandbox: callers must select trusted absolute executables.
No shell, no unbounded buffering, no successful partial output.
"""
from pathlib import Path
import queue
import subprocess  # nosec B404 - trusted fixed operator subprocess
import threading
import time

CHUNK = 65536
MAX_BYTES = 64 * 1024 * 1024


def bounded_output(argv, stream, limit, *, cwd, timeout=90):
    if (not isinstance(argv,(list,tuple)) or not argv
            or not all(isinstance(item,str) for item in argv)
            or not Path(argv[0]).is_absolute()):
        raise ValueError('Expected trusted absolute executable and argv')
    if type(limit) is not int or not 0 < limit <= MAX_BYTES:
        raise ValueError('Invalid output limit')
    if type(timeout) not in (int,float) or not 0 < timeout <= 300:
        raise ValueError('Invalid transfer timeout')
    deadline=time.monotonic()+timeout
    # Portable bounded queue: a slow disk cannot cause unbounded RAM buffering.
    chunks=queue.Queue(maxsize=2)
    stop=threading.Event()
    process=subprocess.Popen(argv,cwd=cwd,stdin=subprocess.DEVNULL,  # nosec B603 B607 - trusted absolute argv, no shell
                             stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    def enqueue(item):
        while not stop.is_set():
            try:
                chunks.put(item,timeout=.1)
                return True
            except queue.Full:
                continue
        return False

    def reader():
        try:
            while not stop.is_set():
                block=process.stdout.read1(CHUNK)
                if not enqueue(block) or not block:
                    return
        except (OSError,ValueError) as exc:
            enqueue(exc)

    worker=threading.Thread(target=reader,daemon=True,name='dmo-evidence-output')
    written=0
    try:
        worker.start()
        while True:
            remaining=deadline-time.monotonic()
            if remaining<=0:
                raise TimeoutError('Evidence transfer deadline exceeded')
            try:
                item=chunks.get(timeout=remaining)
            except queue.Empty as exc:
                raise TimeoutError('Evidence transfer deadline exceeded') from exc
            if isinstance(item,Exception):
                raise OSError('Evidence output pipe failed') from item
            if not item:
                break
            if written+len(item)>limit:
                raise ValueError('Evidence transfer exceeds byte limit')
            if stream.write(item)!=len(item):
                raise OSError('Short evidence output write')
            written+=len(item)
        remaining=deadline-time.monotonic()
        if remaining<=0:
            raise TimeoutError('Evidence transfer deadline exceeded')
        if process.wait(timeout=remaining)!=0:
            raise RuntimeError('Evidence command failed')
        if not written:
            raise ValueError('Empty evidence transfer')
        return written
    finally:
        stop.set()
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        if worker.ident is not None:
            worker.join(timeout=2)
        # A misbehaving trusted executable could leave an inherited pipe open.
        # Do not wait indefinitely or accept its output in that case.
        if worker.is_alive():
            raise RuntimeError('Evidence output reader failed to terminate')
        process.stdout.close()
