"""Shared helpers for the unit tests and the replay tools. Read-only use of locked files and of the dashboard source."""
import ast
import csv
import os
import sys

RT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FEML = os.path.dirname(RT)
for _p in (os.path.join(FEML, 'scripts'), RT):           # locked feature code (read only), then the scorer package
    if _p not in sys.path:
        sys.path.insert(0, _p)

from scorer import config  # noqa: E402

TICKETS = '/home/five/five-eyes/backend/app/tickets.py'


def dev_env(tmp, **over):
    env = {'FEML_OUTPUT_PATH': os.path.join(tmp, 'out', 'web-risk.json'),
           'FEML_RUNLOG_PATH': os.path.join(tmp, 'out', 'runs.json'),
           'FEML_CHECKPOINT_PATH': os.path.join(tmp, 'state', 'checkpoint.json'),
           'FEML_LIB_DIR': os.path.join(FEML, 'scripts'),
           'FEML_MODEL_PATH': os.path.join(FEML, 'models', 'j4', 'm3_final.joblib'),
           'FEML_BASELINE_PATH': os.path.join(FEML, 'models', 'j5', 'explain_baseline.json'),
           'FEML_BUILD_REPORT_PATH': os.path.join(FEML, 'data', 'j4', 'build_report.json'),
           'FEML_EXPECT_PATH': os.path.join(RT, 'config', 'expect.json'),
           'FEML_MANIFEST_PATH': '',
           'FEML_SPLUNK_USER': 'replay', 'FEML_SPLUNK_ROLES': 'replay'}
    env.update(over)
    return env


def dev_cfg(tmp, **over):
    os.makedirs(os.path.join(tmp, 'out'), exist_ok=True)
    os.makedirs(os.path.join(tmp, 'state'), exist_ok=True)
    return config.from_env(dev_env(tmp, **over))


def tickets_functions():
    """make_event_key and KEY_PATTERN taken from the dashboard source by AST (the module itself is not imported)."""
    tree = ast.parse(open(TICKETS, encoding='utf-8').read())
    keep = [n for n in tree.body if (isinstance(n, ast.FunctionDef) and n.name == 'make_event_key')
            or (isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == 'KEY_PATTERN' for t in n.targets))]
    assert len(keep) == 2, 'tickets.py structure changed'
    mod = ast.Module(body=ast.parse('import hashlib, re').body + keep, type_ignores=[])
    ns = {}
    exec(compile(mod, TICKETS, 'exec'), ns)
    return ns['make_event_key'], ns['KEY_PATTERN']


def raw_line(ip, method, uri, status=200, ua='Mozilla/5.0 (X11)', t='19/Nov/2026:10:27:46 +0900'):
    return f'{ip} - - [{t}] "{method} {uri} HTTP/1.1" {status} 123 "-" "{ua}"'


DUMMY_UA = 'Apache/2.4.69 (Debian) (internal dummy connection)'


def write_replay_csv(path, rows):
    with open(path, 'w', newline='', encoding='utf-8') as handle:
        w = csv.DictWriter(handle, fieldnames=['epoch', 'it', 'cd', 'host', 'source', '_raw'])
        w.writeheader()
        for r in rows:
            w.writerow({'epoch': r['epoch'], 'it': r['it'], 'cd': r['cd'], 'host': r.get('host', 'fe-victim'),
                        'source': r.get('source', '/var/log/x.log'), '_raw': r['_raw']})
