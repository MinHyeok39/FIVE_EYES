"""Event sources. Both return rows {'epoch', 'it', 'cd', 'index', 'host', 'raw'} for index time [start, end) and event time
[earliest, latest], sorted by (it, cd). SplunkSource is the live one; ReplaySource reads exported files for the replay test."""
import csv
import hashlib
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request

from . import config as C


class SourceError(Exception):
    pass


class TooManyRows(Exception):
    pass


def _row(epoch, it, cd, index, host, raw):
    return {'epoch': float(epoch), 'it': int(it), 'cd': str(cd), 'index': index, 'host': host, 'raw': raw}


# ---------------------------------------------------------------------------------------------------------------- Splunk
SPL = ('search index={index} sourcetype={st} _index_earliest={s} _index_latest={e}'
       ' | eval epoch=_time, it=_indextime, cd=_cd | fields epoch it cd index host sourcetype _raw | sort 0 it cd')


def build_search(start, end):
    return SPL.format(index=C.INDEX, st=C.SOURCETYPE, s=int(start), e=int(end))


def parse_export_lines(lines, max_rows=C.MAX_ROWS):
    rows = []
    for line in lines:
        if not line or not line.strip():
            continue
        item = json.loads(line)
        for m in item.get('messages') or []:
            if m.get('type') in ('ERROR', 'FATAL', 'WARN'):
                raise SourceError(f"search message {m.get('type')}")
        res = item.get('result')
        if res is not None and not item.get('preview'):
            if res.get('index', C.INDEX) != C.INDEX:
                raise SourceError('unexpected index in result')
            rows.append(_row(res['epoch'], res['it'], res['cd'], C.INDEX, res.get('host'), res['_raw']))
            if len(rows) > max_rows:
                raise TooManyRows(len(rows))
    rows.sort(key=lambda r: (r['it'], r['cd']))
    return rows


def read_token(name='splunk_token'):
    d = os.environ.get('CREDENTIALS_DIRECTORY')
    if not d:
        raise SourceError('credential directory not set')
    try:
        token = open(os.path.join(d, name), encoding='utf-8').read().strip()
    except OSError:
        raise SourceError('credential unreadable')
    if not token:
        raise SourceError('credential empty')
    return token


class SplunkSource:
    def __init__(self, url, ca, token, timeout=55):
        ctx = ssl.create_default_context(cafile=ca)            # hostname check stays on (D13: SAN has 127.0.0.1, localhost)
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
        self._url, self._token, self._timeout = url.rstrip('/'), token, timeout

    @classmethod
    def from_config(cls, cfg):
        return cls(cfg.splunk_url, cfg.splunk_ca, read_token())

    def _open(self, path, data=None):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(self._url + path, data=body, headers={'Authorization': 'Bearer ' + self._token})
        try:
            return self._opener.open(req, timeout=self._timeout)
        except urllib.error.HTTPError as error:
            raise SourceError(f'HTTP {error.code}')
        except (urllib.error.URLError, ssl.SSLError, TimeoutError, OSError) as error:
            raise SourceError(f'connection failure: {error.__class__.__name__}')

    def identity(self):
        with self._open('/services/authentication/current-context?output_mode=json') as r:
            c = json.load(r)['entry'][0]['content']
        return c.get('username'), tuple(sorted(c.get('roles') or []))

    def fetch(self, start, end, earliest, latest, now):
        data = {'search': build_search(start, end), 'earliest_time': str(int(earliest)), 'latest_time': str(int(latest)),
                'output_mode': 'json'}
        try:
            with self._open('/services/search/jobs/export', data) as r:
                return parse_export_lines((line.decode('utf-8') for line in r))
        except (ValueError, KeyError) as error:
            raise SourceError(f'bad export response: {error.__class__.__name__}')
        except (TimeoutError, OSError) as error:
            raise SourceError(f'read failure: {error.__class__.__name__}')


# ---------------------------------------------------------------------------------------------------------------- replay
def visible_delay(cd):
    """Replay only: about 1 row in 20 becomes searchable 60-110 s after its index time (inside the 120 s overlap)."""
    h = hashlib.sha256(cd.encode()).hexdigest()
    return 60 + int(h[8:12], 16) % 51 if int(h[:8], 16) % 20 == 0 else 0


class ReplaySource:
    """Rows from exported CSV files (epoch, it, cd, host, source, _raw). Follows the same window rules as the search."""

    def __init__(self, files, delays=True):
        rows = []
        try:
            for f in files:
                with open(f, newline='', encoding='utf-8') as handle:
                    for r in csv.DictReader(handle):
                        row = _row(r['epoch'], r['it'], r['cd'], C.INDEX, r.get('host'), r['_raw'])
                        row['visible'] = row['it'] + (visible_delay(row['cd']) if delays else 0)
                        rows.append(row)
        except (OSError, KeyError, ValueError) as error:
            raise SourceError(f'replay input unreadable: {error.__class__.__name__}')
        rows.sort(key=lambda r: (r['it'], r['cd']))
        self.rows = rows

    def identity(self):
        return 'replay', ('replay',)

    def fetch(self, start, end, earliest, latest, now):
        out = [r for r in self.rows if start <= r['it'] < end and earliest <= r['epoch'] <= latest and r['visible'] <= now]
        if len(out) > C.MAX_ROWS:
            raise TooManyRows(len(out))
        return [{k: v for k, v in r.items() if k != 'visible'} for r in out]
