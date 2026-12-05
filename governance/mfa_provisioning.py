"""Out-of-band initial MFA enrollment. Legacy pending browser secrets are not trusted."""
import base64
import os
from pathlib import Path
import secrets
import stat

PREFIX = 'oob-v1:'


def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode('ascii')


def pending_token(cipher, secret):
    return PREFIX + cipher.encrypt(secret.encode('ascii')).decode('ascii')


def enrollment_token(value, enabled):
    if not isinstance(value, str) or not value:
        return None
    if value.startswith(PREFIX):
        return value[len(PREFIX):] or None
    # Existing verified accounts remain compatible; previously exposed pending keys do not.
    return value if enabled else None


def write_private(path, secret):
    """Write a new private provisioning file in an operator-owned directory (POSIX)."""
    if os.name != 'posix':
        raise ValueError('Provision on a POSIX host with private filesystem permissions')
    target = Path(path).absolute()
    parent = target.parent
    info = parent.stat()
    if parent.resolve() != parent or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError('Use an existing private, operator-owned directory (0700)')
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='ascii') as stream:
            stream.write(secret + '\n')
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    return target
