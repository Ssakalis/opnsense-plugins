"""Small atomic root-only records. Locks never carry recovery state."""
import contextlib
import fcntl
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

UUID = re.compile('[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}')
REV = re.compile('[a-f0-9]{32}')


def require(ok, code):
    if not ok:
        raise ValueError(code)


def identifier(value):
    require(isinstance(value, str) and UUID.fullmatch(value), 'invalid_id')
    return value


class Deadline(Exception):
    pass


def error_code(exc):
    if isinstance(exc, (Deadline, TimeoutError, subprocess.TimeoutExpired)):
        return 'timeout'
    if isinstance(exc, ValueError) and re.fullmatch('[a-z][a-z0-9_]{0,63}', str(exc)):
        return str(exc)
    return 'internal_error'


def native(op, **payload):
    script = 'profiles.php' if op in ('list', 'put', 'remove', 'guard') else 'adapter.php'
    result = subprocess.run(['/usr/local/bin/php', '-d', 'display_errors=0', str(Path(__file__).with_name(script))],
                            input=json.dumps(dict(payload, op=op)).encode(), stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=40, check=True)
    data = json.loads(result.stdout)
    require(data.get('ok') is True, data.get('error', 'adapter_error'))
    return data


class BoundRecord(dict):
    """A JSON record with a one-use binding to its first prepared file."""
    def __init__(self, value, before_replace):
        super().__init__(value)
        self.before_replace = before_replace


class Store:
    def __init__(self, durable='/conf/mullvadrotator', run='/var/run/mullvadrotator'):
        self.durable, self.run = Path(durable), Path(run)
        for directory in (self.durable, self.run):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            require(not directory.is_symlink() and directory.stat().st_uid == os.geteuid(), 'unsafe_directory')
            if directory.stat().st_mode & 0o077:
                directory.chmod(0o700)

    @contextlib.contextmanager
    def lock(self, name, shared=False, wait=False):
        with (self.run / (name + '.lock')).open('a') as fd:
            flags = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
            try:
                fcntl.flock(fd, flags | (0 if wait else fcntl.LOCK_NB))
            except BlockingIOError:
                raise ValueError('busy') from None
            yield

    def path(self, key, volatile):
        require(re.fullmatch(r'[a-z0-9_-]+', key), 'invalid_id')
        return (self.run if volatile else self.durable) / (key + '.json')

    def read(self, key, volatile=False):
        try:
            record = json.loads(self.path(key, volatile).read_bytes())
            require(isinstance(record, dict), 'corrupt_record')
            return record
        except FileNotFoundError:
            return {}
        except (ValueError, RecursionError):
            raise ValueError('corrupt_record') from None

    def write(self, key, value, volatile=False):
        path = self.path(key, volatile)
        if value is None:
            path.unlink(missing_ok=True)
        else:
            fd, tmp = tempfile.mkstemp(dir=path.parent)
            try:
                with os.fdopen(fd, 'w') as stream:
                    json.dump(value, stream, allow_nan=False, separators=(',', ':'))
                    if not volatile:
                        stream.flush()
                        os.fsync(stream.fileno())
                if isinstance(value, BoundRecord) and value.before_replace is not None:
                    # Rewriting the same data must not transfer file ownership.
                    bind, value.before_replace = value.before_replace, None
                    bind(Path(tmp))
                os.replace(tmp, path)
            finally:
                Path(tmp).unlink(missing_ok=True)
        if not volatile:
            directory = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
