"""Checkpoint: index-time position, recently handled (index, _cd) keys, committed output position, run marker.

Written atomically (temporary file, fsync, os.replace, directory fsync), mode 0600. A missing file means a first start;
an unreadable or malformed file is an error (the run stops instead of starting over, to avoid mass re-processing).
"""
import json
import os
from dataclasses import dataclass, field

SCHEMA = 'fe-ml-cp/1'


class CheckpointError(Exception):
    pass


@dataclass
class Checkpoint:
    cp: int
    slice: int
    seen: dict = field(default_factory=dict)            # record_key -> _indextime (scored, parse_fail and excluded rows)
    out_committed: dict = field(default_factory=dict)   # {'inode': int, 'bytes': int}
    in_progress: str = None                              # run_id while a run is working
    crashes: int = 0                                     # consecutive abnormal ends
    bundle: str = None

    def to_dict(self):
        return {'schema': SCHEMA, 'cp': self.cp, 'slice': self.slice, 'seen': self.seen, 'out_committed': self.out_committed,
                'in_progress': self.in_progress, 'crashes': self.crashes, 'bundle': self.bundle}

    def prune(self, keep_from):
        self.seen = {k: v for k, v in self.seen.items() if v >= keep_from}


def load(path):
    try:
        text = open(path, encoding='utf-8').read()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise CheckpointError(f'unreadable: {error.__class__.__name__}')
    try:
        d = json.loads(text)
        if d.get('schema') != SCHEMA:
            raise ValueError('schema')
        cp = Checkpoint(cp=int(d['cp']), slice=int(d['slice']), seen={str(k): int(v) for k, v in d['seen'].items()},
                        out_committed={k: (None if v is None else int(v)) for k, v in (d.get('out_committed') or {}).items()},
                        in_progress=d.get('in_progress'), crashes=int(d.get('crashes', 0)), bundle=d.get('bundle'))
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise CheckpointError(f'malformed: {error.__class__.__name__}')
    return cp


def _write_tmp(tmp, payload):
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        view = memoryview(payload)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)


def _commit(tmp, path):
    os.replace(tmp, path)
    dfd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def save(path, cp):
    tmp = path + '.tmp'
    _write_tmp(tmp, json.dumps(cp.to_dict(), ensure_ascii=False, separators=(',', ':')).encode('utf-8'))
    _commit(tmp, path)
