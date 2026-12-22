"""Validate a local salt and digest. Never store an exit IP in plaintext."""
from pathlib import Path
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sys
import tempfile

folder = Path.home() / 'Library/Application Support/org.netkitmac.monitor'
file = folder / 'exit-reference.json'


def key(salt, value):
    return hashlib.sha256((salt + '|' + value).encode()).hexdigest()


def trusted(path):
    info = path.stat()
    return not path.is_symlink() and info.st_uid == os.getuid() and not info.st_mode & 0o022


def reference():
    if not (trusted(folder) and trusted(file) and file.is_file() and file.stat().st_size <= 4096):
        raise ValueError
    data = json.loads(file.read_bytes())
    if not (re.fullmatch('[a-f0-9]{48}', data['salt']) and re.fullmatch('[a-f0-9]{64}', data['digest'])):
        raise ValueError
    return data


def main():
    os.umask(0o077)
    if sys.argv[1:] == ['--ready']:
        reference()
        return
    value = sys.stdin.read(64).strip()
    if not value.startswith('TW ') or not ipaddress.IPv4Address(value[3:]).is_global:
        sys.exit(1)
    if sys.argv[1:] == ['--new'] and not sys.stdin.isatty():
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not trusted(folder):
            sys.exit(1)
        salt = secrets.token_hex(24)
        with tempfile.NamedTemporaryFile('w', dir=folder, delete=False) as handle:
            json.dump({'salt': salt, 'digest': key(salt, value)}, handle)
        os.replace(handle.name, file)
    elif len(sys.argv) != 1:
        sys.exit(1)
    data = reference()
    if not hmac.compare_digest(key(data['salt'], value), data['digest']):
        sys.exit(1)


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError):
        sys.exit(1)
