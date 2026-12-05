"""POSIX agent lifecycle: private state, atomic pointers, checked activation.
All commands are locally configured by the operator; no remote command channel.
"""
import contextlib
import json
import os
import re
import stat
import subprocess  # nosec B404 - local operator or fixed validation commands only
import tempfile
from pathlib import Path

from engine.strict_json import decode


def private_dir(path):
    path = Path(path)
    if os.name != 'posix':
        raise ValueError('POSIX lifecycle state required')
    if path.is_symlink() or not path.is_dir():
        raise ValueError('Existing private directory required')
    info = path.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError('Directory must be owned by service user and private (0700)')
    return path.resolve(strict=True)


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def atomic_json(path, value):
    path = Path(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())
            stream.flush(); os.fsync(stream.fileno()); stream.close()
            os.replace(tmp, path); sync_dir(path.parent)
        finally: tmp.unlink(missing_ok=True)


@contextlib.contextmanager
def locked(root):
    import fcntl
    root = private_dir(root)
    fd = os.open(root / '.lifecycle.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError('Invalid lifecycle lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield root
    finally: os.close(fd)


def read_json(path, limit=16384):
    with Path(path).open('rb') as f: raw = f.read(limit + 1)
    return decode(raw, max_bytes=limit)


def pointer_value(root, parent):
    link = root / 'current'
    if not link.is_symlink(): raise ValueError('Current pointer is not a symlink')
    value = link.readlink()
    if len(value.parts) != 2 or value.parts[0] != parent or not re.fullmatch(r'[a-zA-Z0-9.-]{1,100}', value.parts[1]) or value.parts[1] in ('.', '..'):
        raise ValueError('Unexpected current pointer')
    target = root / value
    if target.is_symlink() or not target.is_dir() or (root / parent).is_symlink():
        raise ValueError('Missing or invalid current target')
    return value.parts[1]


def switch_pointer(root, parent, name):
    if not isinstance(name, str) or not re.fullmatch(r'[a-zA-Z0-9.-]{1,100}', name) or name in ('.', '..'):
        raise ValueError('Invalid target name')
    target = root / parent / name
    if (root / parent).is_symlink() or target.is_symlink() or not target.is_dir():
        raise ValueError('Invalid activation target')
    if (root / 'current').exists() and not (root / 'current').is_symlink():
        raise ValueError('Unexpected current path')
    with tempfile.TemporaryDirectory(dir=root) as d:
        link = Path(d) / 'next'; link.symlink_to(Path(parent) / name, target_is_directory=True)
        os.replace(link, root / 'current'); sync_dir(root)


def local_command(argv, timeout=60):
    if not isinstance(argv, list) or not 1 <= len(argv) <= 32 or any(not isinstance(x, str) or not x or '\x00' in x or len(x)>4096 for x in argv) or not Path(argv[0]).is_absolute():
        raise ValueError('Local absolute executable and bounded argument list required')
    if type(timeout) is not int or not 1 <= timeout <= 300: raise ValueError('Invalid timeout')
    result = subprocess.run(argv, shell=False, check=False, timeout=timeout,  # nosec B603 - reviewed local argv, no shell
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if result.returncode: raise RuntimeError('Local lifecycle command failed')


def recover(root, parent, restart, health):
    journal = root / 'activation.json'
    if not journal.exists(): return False
    state = read_json(journal)
    if set(state) != {'previous','candidate','parent'} or state['parent'] != parent:
        raise ValueError('Invalid activation journal')
    if pointer_value(root, parent) not in (state['previous'], state['candidate']):
        raise ValueError('Unexpected pointer; operator recovery required')
    switch_pointer(root, parent, state['previous'])
    restart(); health()
    journal.unlink(); sync_dir(root)
    return True


def activate(root, parent, candidate, restart, health):
    """Caller must hold lock. Journal survives crash; recovery reverts to prior target."""
    if (root / 'activation.json').exists(): raise RuntimeError('Recover interrupted activation first')
    previous = pointer_value(root, parent)
    if previous == candidate: raise ValueError('Already active')
    atomic_json(root / 'activation.json', {'previous':previous,'candidate':candidate,'parent':parent})
    try:
        switch_pointer(root, parent, candidate); restart(); health()
    except BaseException:
        recover(root, parent, restart, health)
        raise
    (root / 'activation.json').unlink(); sync_dir(root)
