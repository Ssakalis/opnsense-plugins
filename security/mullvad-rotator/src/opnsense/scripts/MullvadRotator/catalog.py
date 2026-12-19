"""Read-only Mullvad public relay protocol and last-known-valid cache."""
import base64
import collections
import email.utils
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
import re
import ssl
import stat
import tempfile
import time
import urllib.error
import urllib.request
import zlib
from contextlib import nullcontext, suppress
from datetime import timezone
from pathlib import Path

URL = 'https://api.mullvad.net/www/relays/all'
WIRE_LIMIT = 4 * 1024**2
DATA_LIMIT = 8 * 1024**2
MAX_AGE = 72 * 3600
RETRY_RECOVERY = 900
MAX_RETRY = 365 * 86400
MAX_RELAYS = 2048
LABEL = r"[\w ,.'&()+-]{1,80}"


def public_ip(value, family):
    """Only direct unicast literals. In particular no names, scopes, 6to4 or mapped v4."""
    if not isinstance(value, str) or '%' in value:
        raise ValueError('invalid_ip')
    ip = ipaddress.ip_address(value)
    if ip.version != family or not ip.is_global or ip.is_multicast or ip.is_reserved:
        raise ValueError('invalid_ip')
    if family == 6 and (ip.ipv4_mapped or ip.sixtofour or ip.teredo or ip.is_site_local):
        raise ValueError('invalid_ip')
    return str(ip)


def _coordinate(value):
    return (int.from_bytes(base64.b64decode(value), 'little') & (2**255 - 1)) % (2**255 - 19)


def valid_key(value):
    if not isinstance(value, str) or len(value) != 44:
        return False
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        return False
    if len(raw) != 32 or base64.b64encode(raw).decode() != value:
        return False
    # Public Montgomery u-coordinate. Three doublings exclude low order points
    # whose cofactor multiple is infinity (RFC 7748, X25519).
    prime = 2**255 - 19
    x, z = _coordinate(value), 1
    for _ in range(3):
        a, b = (x + z)**2 % prime, (x - z)**2 % prime
        x, z = a * b % prime, (a - b) * (a + 121665 * (a - b)) % prime
    return z != 0


def _relay(raw):
    errors = []

    def label(field, pattern=LABEL, required=False):
        val = raw.get(field)
        if val is None and not required:
            return None
        if not isinstance(val, str) or not re.fullmatch(pattern, val):
            errors.append('invalid_' + field)
            return None
        return val

    def boolean(field, required=False):
        val = raw.get(field)
        if type(val) is bool or (val is None and not required):
            return val
        errors.append('invalid_' + field)
        return None

    record = {
        'type': 'wireguard', 'hostname': label('hostname', r'[a-z0-9][a-z0-9-]{0,62}', True),
        'country_code': (label('country_code', r'[a-zA-Z]{2}', True) or '').upper(),
        'city_code': label('city_code', r'[a-z0-9-]{1,16}'),
        'country_name': label('country_name'), 'city_name': label('city_name'),
        'provider': label('provider'), 'active': boolean('active', True), 'owned': boolean('owned'),
        'stboot': boolean('stboot'),
        'multihop_port': raw.get('multihop_port'), 'pubkey': raw.get('pubkey'), 'errors': errors
    }
    port = record['multihop_port']
    if port is not None and (type(port) is not int or not 1 <= port <= 65535):
        errors.append('invalid_multihop_port')
        record['multihop_port'] = None
    if not valid_key(record['pubkey']):
        errors.append('invalid_pubkey')
        record['pubkey'] = None
    for family in (4, 6):
        field = f'ipv{family}_addr_in'
        record[field] = None
        if raw.get(field) is not None:
            try:
                record[field] = public_ip(raw[field], family)
            except ValueError:
                errors.append('invalid_' + field)
    if not (record['ipv4_addr_in'] or record['ipv6_addr_in']):
        errors.append('invalid_addresses')
    return record


def parse(data):
    """Keep inactive and damaged rows visible, but quarantine identity conflicts."""
    if not isinstance(data, list):
        raise ValueError('catalog_schema')
    rows = []
    for raw in data:
        if not isinstance(raw, dict) or not isinstance(raw.get('type'), str):
            raise ValueError('catalog_schema')
        if raw['type'] == 'wireguard':
            if len(rows) >= MAX_RELAYS:
                raise ValueError('catalog_size')
            rows.append(_relay(raw))
    if not rows:
        raise ValueError('catalog_empty')
    for field in ('hostname', 'pubkey', 'ipv4_addr_in', 'ipv6_addr_in', 'multihop_port'):
        values = [r[field] for r in rows]
        if field == 'pubkey':
            # X25519 ignores the top bit and reduces u modulo the field prime.
            values = [_coordinate(v) if v else None for v in values]
        counts = collections.Counter(v for v in values if v is not None)
        for row, value in zip(rows, values):
            if counts[value] > 1:
                row['errors'].append('duplicate_' + field)
    return rows


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _read(response, deadline):
    encoding = response.headers.get('Content-Encoding', 'identity').lower()
    if encoding not in ('identity', 'gzip'):
        raise ValueError('catalog_encoding')
    length = response.headers.get('Content-Length')
    if length is not None and (not re.fullmatch('[0-9]{1,10}', length) or int(length) > WIRE_LIMIT):
        raise ValueError('catalog_size')
    wire, contents = 0, bytearray()
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS) if encoding == 'gzip' else None
    while True:
        chunk = response.read1(65536)
        if time.monotonic() > deadline:
            raise TimeoutError
        if not chunk:
            break
        wire += len(chunk)
        if wire > WIRE_LIMIT:
            raise ValueError('catalog_size')
        contents.extend(decoder.decompress(chunk, DATA_LIMIT + 1 - len(contents)) if decoder else chunk)
        if len(contents) > DATA_LIMIT:
            raise ValueError('catalog_size')
    if length is not None and int(length) != wire:
        raise ValueError('catalog_size')
    if decoder and (not decoder.eof or decoder.unused_data):
        raise ValueError('catalog_encoding')
    return contents


def _atomic(path, content):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(tmp).unlink(missing_ok=True)


def valid_backoff(value, now):
    return value if type(value) is int and 0 <= value <= now + MAX_RETRY else 0


_DAY = r'(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)'
_MONTH = r'(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)'
_TIME = r'[0-9]{2}:[0-9]{2}:[0-9]{2}'
_ASCTIME = re.compile(rf'{_DAY} {_MONTH} [ 0-9][0-9] {_TIME} [0-9]{{4}}')
_DATED = re.compile(rf'(?:{_DAY}, [0-9]{{2}} {_MONTH} [0-9]{{4}}|'
                    rf'(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), [0-9]{{2}}-{_MONTH}-[0-9]{{2}})'
                    rf' {_TIME} (?:[A-Za-z]{{1,5}}|[+-][0-9]{{2}}[0-5][0-9])')


def _delay(headers, now):
    value = (headers or {}).get('Retry-After')
    retry = value.strip(' \t') if isinstance(value, str) else ''
    try:
        if re.fullmatch('[0-9]+', retry):
            delay = int(retry)
        else:
            # The mail parser also accepts incomplete dates and unknown zones.
            # Only the obsolete HTTP asctime form omits its UTC offset.
            asctime = _ASCTIME.fullmatch(retry)
            if not asctime and not _DATED.fullmatch(retry):
                raise ValueError
            date = email.utils.parsedate_to_datetime(retry)
            if asctime:
                date = date.replace(tzinfo=timezone.utc)
            elif date.tzinfo is None:
                raise ValueError
            delay = int(date.timestamp()) - now
    except (OSError, OverflowError, TypeError, ValueError):
        delay = RETRY_RECOVERY
    if delay > MAX_RETRY:
        delay = RETRY_RECOVERY
    return int(now + max(60, delay))


def _version(rows):
    return hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()


class RateLimit(ValueError):
    """Keep the received deadline available to the lease owner even if the retry file fails."""
    def __init__(self, deadline):
        super().__init__('catalog_rate_limit')
        self.deadline = deadline


class Catalog:
    def __init__(self, directory, opener=None, *, publish=nullcontext, clock=None):
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.cache = self.directory / 'relays.json'
        self.backoff = self.directory / 'retry'
        self.opener = opener
        self.publish = publish
        self.clock = clock
        self.before_download = None

    def _read_retry(self, now):
        # A missing file is normal. Malformed contents, inaccessible storage
        # and a concurrent replacement are distinct from a missing deadline.
        try:
            fd = os.open(self.backoff, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        except FileNotFoundError:
            return 0
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise OSError
            data = stream.read(11)
            if not os.path.samestat(info, self.backoff.lstat()):
                raise OSError
        if re.fullmatch(rb'[0-9]{1,10}', data) and int(data) <= now + MAX_RETRY:
            return int(data)
        return None

    def retry_after(self, now=None):
        try:
            return self._read_retry(time.time() if now is None else now)
        except OSError:
            return None

    def load(self, now, allow_stale=False):
        try:
            if self.cache.stat().st_size > DATA_LIMIT * 2:
                raise ValueError
            result = json.loads(self.cache.read_bytes())
            age = now - result['fetched']
            if result['version'] != _version(result['relays']):
                raise ValueError
        except FileNotFoundError:
            raise ValueError('catalog_missing') from None
        except (ValueError, KeyError, TypeError, RecursionError):
            raise ValueError('catalog_corrupt') from None
        if not allow_stale and not 0 <= age <= MAX_AGE:
            raise ValueError('catalog_stale')
        return result

    def _download(self, now):
        def rate_limit(headers):
            received = self.clock() if self.clock else now
            until = _delay(headers, received)
            # An I/O error entering publication must not turn a received
            # deadline into a network failure. The worker rechecks its lease
            # at completion. A proven ownership change still aborts publication.
            with suppress(OSError):
                with self.publish() as backoff:
                    current = self.retry_after(self.clock() if self.clock else now)
                    until = max(until, current or 0, backoff or 0)
                    if current is not None and current < until:
                        _atomic(self.backoff, str(until).encode())
            raise RateLimit(until) from None

        request = urllib.request.Request(URL, headers={'Accept-Encoding': 'gzip'})
        opener = self.opener or urllib.request.build_opener(
            _NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        deadline = time.monotonic() + 20
        try:
            with opener.open(request, timeout=10) as response:
                if response.status == 429:
                    rate_limit(response.headers)
                if response.status != 200 or response.geturl() != URL:
                    raise ValueError('catalog_http')
                content = _read(response, deadline)
        except urllib.error.HTTPError as err:
            with err:
                if err.code == 429:
                    rate_limit(err.headers)
                raise ValueError('catalog_http') from None
        except (OSError, http.client.HTTPException, zlib.error):
            raise ValueError('catalog_network') from None
        try:
            return parse(json.loads(content))
        except (json.JSONDecodeError, UnicodeError, RecursionError):
            raise ValueError('catalog_schema') from None

    def refresh(self, now, *, repair=False):
        with (self.directory / 'catalog.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            retry = self.retry_after(now)
            if retry is None and repair:
                # Only a leased worker after the durable delay can replace
                # malformed bytes. Preserve unreadable files and newer limits.
                with self.publish() as backoff:
                    if backoff and backoff > now:
                        raise RateLimit(backoff)
                    try:
                        retry = self._read_retry(now)
                        if retry is None:
                            _atomic(self.backoff, b'0')
                            retry = 0
                    except OSError:
                        raise ValueError('catalog_retry_invalid') from None
            if retry is None:
                raise ValueError('catalog_retry_invalid')
            if retry > now:
                raise RateLimit(retry)
            if self.before_download:
                self.before_download()
            rows = self._download(now)
            active = [r for r in rows if not r['errors'] and r['active']]
            rejected = sum(bool(r['errors']) for r in rows)
            # A first snapshot can support single-hop even without any published
            # exit ports. Preserve the exit pool contraction guard on updates.
            if not active:
                raise ValueError('catalog_unusable')
            if self.cache.exists():
                try:
                    old = self.load(now, allow_stale=True)
                except ValueError:
                    old = None
                if old:
                    if rejected:
                        raise ValueError('catalog_invalid_rows')
                    previous = old['relays']
                    for check in (lambda r: True, lambda r: r['active'],
                                  lambda r: r['active'] and r['multihop_port'] is not None):
                        before = sum(1 for r in previous if check(r))
                        after = sum(1 for r in rows if check(r))
                        if after < 0.8 * before:
                            raise ValueError('catalog_shrunk')
            result = {'fetched': int(now), 'version': _version(rows), 'rejected': rejected, 'relays': rows}
            # Never block native transactions during the network fetch.
            content = json.dumps(result).encode()
            with self.publish():
                _atomic(self.cache, content)
            return result
