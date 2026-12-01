#!/usr/bin/env python3
"""Replay test driver (criteria: reports/j6/재생시험_기준.json). One new process per simulated minute (now = :05),
each in its own systemd user scope with MemoryMax=400M, nice 19, one thread, python -I -B, like the timer would run it.

  replay_driver.py            run A, B, C, C_fault, the integrity cases and the journald check, then stop
Results: reports/j6/replay/<name>/{out/web-risk.json, out/runs.json, state/checkpoint.json, stderr.log}, launches.json.
Refuses to run if reports/j6/replay exists. Scratch copies for the integrity cases go to FEML_SCRATCH."""
import fcntl
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

FEML = os.path.expanduser('~/fe-ml')
RT = os.path.join(FEML, 'rt')
sys.path.insert(0, os.path.join(RT, 'tests'))
from common import dev_env  # noqa: E402

PY = os.path.join(FEML, '.venv-ml/bin/python')
OUT = os.path.join(FEML, 'reports/j6/replay')
SCRATCH = os.environ['FEML_SCRATCH']
DATA = {'A': ['reports/j6/inputs/artex_20261107.csv'],
        'B': ['rt/replay/web_run1_20261119.csv', 'rt/replay/web_run2_20261119.csv'],
        'C': ['rt/replay/web_run3_20261123.csv', 'rt/replay/web_run4_20261123.csv']}
KST = 9 * 3600
# fault minutes of the criteria (C_fault), KST wall clock on 2026-11-23
FAULTS = {'11:25:05': 'after_write', '11:27:05': 'mid_write', '11:29:05': 'after_cp_tmp', '11:31:05': 'before_write',
          '11:33:05': 'source_error', '11:34:05': 'source_error', '11:35:05': 'source_error', '12:50:05': 'lock_held',
          '12:52:05': 'bad_expect'}


def hhmmss(epoch):
    t = (int(epoch) + KST) % 86400
    return f'{t // 3600:02d}:{t % 3600 // 60:02d}:{t % 60:02d}'


def schedule(files):
    its = []
    for f in files:
        import csv
        its += [int(r['it']) for r in csv.DictReader(open(os.path.join(FEML, f), newline='', encoding='utf-8'))]
    first = (min(its) - 120) // 60 * 60
    last = (max(its) + 240) // 60 * 60
    return [m + 5 for m in range(first, last + 60, 60)]


def base_env(d, **over):
    env = {k: os.environ[k] for k in ('PATH', 'HOME', 'LANG', 'XDG_RUNTIME_DIR', 'DBUS_SESSION_BUS_ADDRESS') if k in os.environ}
    env.update(OMP_NUM_THREADS='1', OPENBLAS_NUM_THREADS='1', MKL_NUM_THREADS='1')
    env.update(dev_env(d, FEML_MANIFEST_PATH=os.path.join(RT, 'MANIFEST.sha256')))
    env.update(over)
    return env


def launch(cmd, env, stderr_path, cwd=FEML):
    full = ['systemd-run', '--user', '--scope', '-q', '-p', 'MemoryMax=400M', '-p', 'MemorySwapMax=0', 'nice', '-n', '19'] + cmd
    t0 = time.monotonic()
    with open(stderr_path, 'ab') as err:
        proc = subprocess.Popen(full, env=env, cwd=cwd, stdout=subprocess.DEVNULL, stderr=err)
        _, status, ru = os.wait4(proc.pid, 0)
    rc = os.waitstatus_to_exitcode(status)
    return {'rc': rc, 'wall_s': round(time.monotonic() - t0, 2), 'child_maxrss_mb': round(ru.ru_maxrss / 1024, 1)}


def scorer_cmd(files, now):
    args = ['--once', '--source', 'replay']
    for f in files:
        args += ['--replay-file', os.path.join(FEML, f)]
    return args + ['--now', str(now)]


def run_dataset(name, files, faults=None):
    d = os.path.join(OUT, name)
    os.makedirs(os.path.join(d, 'out'))
    os.makedirs(os.path.join(d, 'state'))
    launches = []
    bad_expect = None
    for now in schedule(files):
        fault = (faults or {}).get(hhmmss(now))
        env = base_env(d)
        cmd = [PY, '-I', '-B', os.path.join(RT, 'run_scorer.py')] + scorer_cmd(files, now)
        lock = None
        if fault in ('after_write', 'mid_write', 'after_cp_tmp', 'before_write', 'source_error'):
            cmd = [PY, '-I', '-B', os.path.join(RT, 'tools/fault_run.py'), fault, '--'] + scorer_cmd(files, now)
        elif fault == 'lock_held':
            lock = open(os.path.join(d, 'state', 'run.lock'), 'a')
            fcntl.flock(lock, fcntl.LOCK_EX)
        elif fault == 'bad_expect':
            exp = json.load(open(os.path.join(RT, 'config/expect.json')))
            exp['files']['model'] = '0' * 64
            bad_expect = os.path.join(d, 'bad_expect.json')
            json.dump(exp, open(bad_expect, 'w'))
            env['FEML_EXPECT_PATH'] = bad_expect
        res = launch(cmd, env, os.path.join(d, 'stderr.log'))
        if lock:
            lock.close()
        launches.append(dict(now=now, kst=hhmmss(now), fault=fault, **res))
    json.dump(launches, open(os.path.join(d, 'launches.json'), 'x'), indent=1)
    return launches


def integrity_cases():
    """C5: five tampered setups. Replay file does not exist, so reading input would give another status."""
    root = os.path.join(OUT, 'integrity')
    scratch = os.path.join(SCRATCH, 'integrity')
    shutil.rmtree(scratch, ignore_errors=True)
    os.makedirs(scratch)
    results = []
    exp = json.load(open(os.path.join(RT, 'config/expect.json')))

    def flipped_copy(src, dst):
        data = bytearray(open(src, 'rb').read())
        data[-1] ^= 0x01
        open(dst, 'wb').write(bytes(data))

    for case in ('model_byte', 'j2_common_byte', 'j5_explain_byte', 'python_version', 'sklearn_version'):
        d = os.path.join(root, case)
        os.makedirs(os.path.join(d, 'out'))
        os.makedirs(os.path.join(d, 'state'))
        cp = {'schema': 'fe-ml-cp/1', 'cp': 1795400000, 'slice': 600, 'seen': {}, 'out_committed': {'inode': None, 'bytes': 0},
              'in_progress': None, 'crashes': 0, 'bundle': None}
        cp_path = os.path.join(d, 'state', 'checkpoint.json')
        json.dump(cp, open(cp_path, 'w'))
        cp_sha = hashlib.sha256(open(cp_path, 'rb').read()).hexdigest()
        over = {}
        if case == 'model_byte':
            p = os.path.join(scratch, 'm3_final.joblib')
            flipped_copy(os.path.join(FEML, 'models/j4/m3_final.joblib'), p)
            over['FEML_MODEL_PATH'] = p
        elif case in ('j2_common_byte', 'j5_explain_byte'):
            lib = os.path.join(scratch, case + '_lib')
            os.makedirs(lib)
            for f in ('j2_common.py', 'j5_explain.py'):
                shutil.copyfile(os.path.join(FEML, 'scripts', f), os.path.join(lib, f))
            flipped_copy(os.path.join(FEML, 'scripts', case.replace('_byte', '') + '.py'), os.path.join(lib, case.replace('_byte', '') + '.py'))
            over['FEML_LIB_DIR'] = lib
        else:
            bad = json.loads(json.dumps(exp))
            bad['versions'][case.replace('_version', '')] = '0.0.0'
            p = os.path.join(scratch, case + '_expect.json')
            json.dump(bad, open(p, 'w'))
            over['FEML_EXPECT_PATH'] = p
        stderr_path = os.path.join(d, 'stderr.log')
        open(stderr_path, 'w').close()
        st = os.stat(stderr_path)
        env = base_env(d, JOURNAL_STREAM=f'{st.st_dev}:{st.st_ino}', **over)
        cmd = [PY, '-I', '-B', os.path.join(RT, 'run_scorer.py'), '--once', '--source', 'replay',
               '--replay-file', os.path.join(scratch, 'does-not-exist.csv'), '--now', '1795400605']
        res = launch(cmd, env, stderr_path)
        out = os.path.join(d, 'out', 'web-risk.json')
        results.append(dict(case=case, **res, checkpoint_unchanged=hashlib.sha256(open(cp_path, 'rb').read()).hexdigest() == cp_sha,
                            output_lines=sum(1 for _ in open(out)) if os.path.exists(out) else 0,
                            stderr_first=open(stderr_path, encoding='utf-8').read().splitlines()[:1]))
    json.dump(results, open(os.path.join(root, 'results.json'), 'x'), ensure_ascii=False, indent=1)
    return results


def journald_check():
    """Reference only: one integrity failure as a transient user service, then read its err-level journal lines."""
    d = os.path.join(OUT, 'journald')
    os.makedirs(os.path.join(d, 'out'))
    os.makedirs(os.path.join(d, 'state'))
    exp = json.load(open(os.path.join(RT, 'config/expect.json')))
    exp['versions']['python'] = '0.0.0'
    p = os.path.join(SCRATCH, 'journald_expect.json')
    json.dump(exp, open(p, 'w'))
    unit = f'fe-ml-j6-journal-{int(time.time())}'
    env = base_env(d, FEML_EXPECT_PATH=p)
    sets = []
    for k, v in env.items():
        if k.startswith(('FEML_', 'OMP_', 'OPENBLAS_', 'MKL_')):
            sets += ['-E', f'{k}={v}']
    cmd = ['systemd-run', '--user', '--wait', '--collect', '-q', '--unit', unit, '-p', f'WorkingDirectory={FEML}',
           '-p', 'MemoryMax=400M', '-p', 'MemorySwapMax=0'] + sets + [
           PY, '-I', '-B', os.path.join(RT, 'run_scorer.py'), '--once', '--source', 'replay',
           '--replay-file', os.path.join(SCRATCH, 'does-not-exist.csv'), '--now', '1795400605']
    r = subprocess.run(cmd, env={k: os.environ[k] for k in ('PATH', 'HOME', 'XDG_RUNTIME_DIR', 'DBUS_SESSION_BUS_ADDRESS') if k in os.environ},
                       capture_output=True, text=True)
    time.sleep(1)
    j = subprocess.run(['journalctl', '--user', '-u', unit, '-p', 'err', '-o', 'cat', '--no-pager'], capture_output=True, text=True)
    res = {'unit': unit, 'systemd_run_rc': r.returncode, 'systemd_run_stderr': r.stderr.strip()[-300:],
           'journal_err_lines': [l for l in j.stdout.splitlines() if l.strip()]}
    json.dump(res, open(os.path.join(d, 'result.json'), 'x'), ensure_ascii=False, indent=1)
    return res


def main():
    os.makedirs(OUT)
    summary = {'started': time.strftime('%Y-%m-%d %H:%M:%S')}
    for name in ('A', 'B', 'C'):
        ls = run_dataset(name, DATA[name])
        summary[name] = {'launches': len(ls), 'rc': sorted({x['rc'] for x in ls}), 'wall_s': round(sum(x['wall_s'] for x in ls), 1)}
        print(name, summary[name], flush=True)
    ls = run_dataset('C_fault', DATA['C'], FAULTS)
    summary['C_fault'] = {'launches': len(ls), 'faults': {x['kst']: [x['fault'], x['rc']] for x in ls if x['fault']},
                          'wall_s': round(sum(x['wall_s'] for x in ls), 1)}
    print('C_fault', summary['C_fault'], flush=True)
    summary['integrity'] = [{k: r[k] for k in ('case', 'rc', 'checkpoint_unchanged', 'output_lines')} for r in integrity_cases()]
    print('integrity', summary['integrity'], flush=True)
    summary['journald'] = journald_check()
    print('journald', summary['journald'], flush=True)
    summary['finished'] = time.strftime('%Y-%m-%d %H:%M:%S')
    json.dump(summary, open(os.path.join(OUT, 'driver_summary.json'), 'x'), ensure_ascii=False, indent=1)


if __name__ == '__main__':
    main()
