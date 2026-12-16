"""Start-of-run integrity check. Nothing is searched or scored unless every check passes.

expect.json (root-owned in /opt) holds the sha256 of the locked files and the package versions of the 11/23 test environment.
The code bundle is checked against MANIFEST.sha256 (paths relative to the manifest's directory).
"""
import hashlib
import importlib
import json
import os
import platform
import sys

from . import config as C

LOCKED = ('model', 'j2_common', 'j5_explain', 'explain_baseline', 'build_report')


class IntegrityError(Exception):
    pass


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as handle:
        for block in iter(lambda: handle.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def locked_paths(cfg):
    return {'model': cfg.model_path, 'j2_common': os.path.join(cfg.lib_dir, 'j2_common.py'),
            'j5_explain': os.path.join(cfg.lib_dir, 'j5_explain.py'), 'explain_baseline': cfg.baseline_path,
            'build_report': cfg.build_report_path}


def versions():
    import numpy, pandas, scipy, sklearn, joblib
    return {'python': platform.python_version(), 'sklearn': sklearn.__version__, 'numpy': numpy.__version__,
            'pandas': pandas.__version__, 'scipy': scipy.__version__, 'joblib': joblib.__version__}


def check(cfg):
    """Return {'hashes', 'code_sha256', 'versions'} or raise IntegrityError."""
    try:
        exp = json.load(open(cfg.expect_path, encoding='utf-8'))
    except (OSError, ValueError) as error:
        raise IntegrityError(f'expect file unreadable: {error.__class__.__name__}')
    hashes = {}
    for name, path in locked_paths(cfg).items():
        try:
            got = sha256(path)
        except OSError as error:
            raise IntegrityError(f'{name} unreadable: {error.__class__.__name__}')
        if got != exp.get('files', {}).get(name):
            raise IntegrityError(f'{name} sha256 mismatch')
        hashes[name] = got
    code = None
    if cfg.manifest_path:
        base = os.path.dirname(os.path.abspath(cfg.manifest_path))
        try:
            lines = open(cfg.manifest_path, encoding='utf-8').read().splitlines()
            code = sha256(cfg.manifest_path)
        except OSError as error:
            raise IntegrityError(f'manifest unreadable: {error.__class__.__name__}')
        for line in lines:
            if not line.strip():
                continue
            digest, rel = line.split(maxsplit=1)
            try:
                ok = sha256(os.path.join(base, rel.strip())) == digest
            except OSError:
                ok = False
            if not ok:
                raise IntegrityError(f'bundle file mismatch: {rel.strip()}')
    got_v = versions()
    want_v = exp.get('versions', {})
    bad = sorted(k for k in want_v if got_v.get(k) != want_v[k]) + sorted(k for k in got_v if k not in want_v)
    if bad:
        raise IntegrityError('version mismatch: ' + ', '.join(f'{k} {got_v.get(k)} != {want_v.get(k)}' for k in bad))
    if exp.get('threshold') != C.THRESHOLD or exp.get('ref_low') != C.REF_LOW:
        raise IntegrityError('threshold mismatch')
    return {'hashes': hashes, 'code_sha256': code, 'versions': got_v}


def import_libs(cfg):
    """Import the verified j2_common.py and j5_explain.py from lib_dir and make sure those very files were imported."""
    lib = os.path.abspath(cfg.lib_dir)
    if lib not in sys.path:
        sys.path.insert(0, lib)
    mods = {}
    for name in ('j2_common', 'j5_explain'):
        mod = importlib.import_module(name)
        if os.path.realpath(mod.__file__) != os.path.realpath(os.path.join(lib, name + '.py')):
            raise IntegrityError(f'{name} imported from an unexpected path')
        mods[name] = mod
    return mods['j2_common'], mods['j5_explain']


def check_features(j2, build_report_path):
    br = json.load(open(build_report_path, encoding='utf-8'))
    if list(j2.features_B('GET', '/')) != br['b_columns'] or list(j2.features_K('GET', '/')) != br['k_columns']:
        raise IntegrityError('feature columns differ from build_report.json')
    feats = br['b_columns'] + br['k_columns']
    if j2.check_feature_names(feats):
        raise IntegrityError('forbidden feature name')
    return feats
