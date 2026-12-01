"""One timer run (plan chapter 5-1). The source is injected (Splunk live, files for replay); everything else is the same.

Order inside a window: search -> exclude -> drop already handled (index, _cd) -> parse -> score -> evidence -> one output
write + fsync -> checkpoint save. A runs.json line is written for every run that gets past start-up, whatever happens.
"""
import fcntl
import json
import logging
import os
import resource
import secrets
import time
from datetime import datetime, timezone

from . import SCHEMA_RECORD, SCHEMA_RUN
from . import checkpoint as CP
from . import config as C
from . import integrity, record, writer
from .evidence import NOTE, Evidence
from .score import Scorer
from .sources import SourceError, TooManyRows

log = logging.getLogger('fe-ml')

EXIT = {'ok': 0, 'locked': 0, 'splunk_error': 1, 'write_error': 1, 'integrity_fail': 2, 'identity_fail': 3,
        'too_many_rows': 4, 'checkpoint_invalid': 5, 'stuck': 6, 'error': 7}
LEVEL = {'ok': logging.INFO, 'locked': logging.WARNING}


class IdentityError(Exception):
    pass


def _cgroup():
    out = {}
    try:
        cg = open('/proc/self/cgroup').read().strip().split('::')[-1]
        for name in ('memory.peak', 'memory.events'):
            try:
                out[name] = open(f'/sys/fs/cgroup{cg}/{name}').read().strip()
            except OSError:
                pass
    except OSError:
        pass
    peak = int(out['memory.peak']) if out.get('memory.peak', '').isdigit() else None
    events = dict(l.split() for l in out.get('memory.events', '').splitlines() if len(l.split()) == 2)
    return peak, int(events['oom_kill']) if 'oom_kill' in events else None


def _p95(values):
    if not values:
        return None
    v = sorted(values)
    return round(v[min(len(v) - 1, int(0.95 * (len(v) - 1) + 0.5))], 1)


def build_records(rows, cp, j2, scorer, ev, clock, summary, run_id, hashes):
    """Turn fetched rows into output lines. Updates cp.seen for every handled row (also excluded ones)."""
    batch, todo = {}, []
    for row in rows:
        key = f"{row['index']}:{row['cd']}"
        if key in cp.seen or key in batch:
            summary['already_recorded'] += 1
            continue
        p = record.parse(j2.REX, row['raw'])
        if record.is_dummy(p):
            batch[key] = row['it']
            summary['excluded_dummy'] += 1
            summary['excluded_cds'].append(row['cd'])
            continue
        batch[key] = row['it']
        todo.append((key, row, p))
    scored = [(k, r, p) for k, r, p in todo if p is not None]
    risks = dict(zip((k for k, _, _ in scored), scorer.risks([(p['method'], p['uri']) for _, _, p in scored])))
    lines = []
    for key, row, p in todo:
        risk = risks.get(key)
        rec = {'schema': SCHEMA_RECORD, 'record_key': key, 'cd': row['cd'],
               'event_key': record.make_event_key(row['index'], row['epoch'], row['raw']),
               'event_time': int(row['epoch']), 'event_time_kst': record.kst(row['epoch']), 'index_time': row['it'],
               'host': row['host'], 'status': 'scored' if p else 'parse_fail'}
        if p:
            path, pt, query, qt = record.path_query(p['uri'])
            items, kinds, est = ev.get(p['method'], p['uri'], risk)
            rec.update(src=p['src'], method=p['method'], path=path, path_truncated=pt, query=query, query_truncated=qt,
                       risk=risk, band=record.band(risk), threshold=C.THRESHOLD, evidence=items, evidence_kinds=kinds,
                       evidence_note=NOTE if items else None, evidence_status=est)
            summary['suspect'] += risk >= C.THRESHOLD
            summary['ref'] += C.REF_LOW <= risk < C.THRESHOLD
        else:
            rec.update(src=None, method=None, path=None, path_truncated=False, query=None, query_truncated=False, risk=None,
                       band=None, threshold=C.THRESHOLD, evidence=[], evidence_kinds=[], evidence_note=None, evidence_status='n/a')
            summary['parse_fail'] += 1
        rec.update(model_sha256=hashes['model'], code_sha256=hashes['code'], run_id=run_id)
        lines.append(rec)
    now = clock()
    for rec in lines:
        rec['scored_at'] = round(now, 3)
        rec['lag_s'] = round(now - rec['event_time'], 1)
        summary['_lags'].append(rec['lag_s'])
    return [json.dumps(r, ensure_ascii=False, separators=(',', ':')) for r in lines], batch


def run_once(cfg, make_source, clock=time.time):
    t0 = time.monotonic()
    run_id = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + secrets.token_hex(2)
    summary = {'schema': SCHEMA_RUN, 'run_id': run_id, 'run_started': int(clock()), 'status': None, 'windows': [],
               'fetched': 0, 'excluded_dummy': 0, 'excluded_cds': [], 'already_recorded': 0, 'recorded': 0, 'parse_fail': 0,
               'suspect': 0, 'ref': 0, 'notes': [], '_lags': []}
    os.makedirs(cfg.state_dir, exist_ok=True)
    lock = open(os.path.join(cfg.state_dir, 'run.lock'), 'a')
    cp = None
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            summary['status'] = 'locked'
            return _finish(cfg, summary, t0, clock)
        try:
            integ = integrity.check(cfg)
            summary.update(model_sha256=integ['hashes']['model'], code_sha256=integ['code_sha256'],
                           python=integ['versions']['python'], sklearn=integ['versions']['sklearn'])
            j2, j5 = integrity.import_libs(cfg)
            feats = integrity.check_features(j2, cfg.build_report_path)
            hashes = {'model': integ['hashes']['model'], 'code': integ['code_sha256']}
            cp = CP.load(cfg.checkpoint_path)
            now = clock()
            if cp is None:                                    # first start: from now on, no backfill (D12)
                cp = CP.Checkpoint(cp=int(now) - C.INDEX_LAG, slice=C.SLICE, out_committed=writer.position(cfg.output_path),
                                   bundle=hashes['code'])
                CP.save(cfg.checkpoint_path, cp)
                summary.update(status='ok', cp_after=cp.cp, slice=cp.slice)
                summary['notes'].append('initialized')
                return _finish(cfg, summary, t0, clock)
            summary['cp_before'] = cp.cp
            if cp.in_progress:                                # the previous run ended abnormally
                summary['recovered'] = cp.in_progress
                cp.crashes += 1
                cp.slice = max(C.MIN_SLICE, cp.slice // 2)
                if cp.crashes >= C.STUCK_AFTER:
                    summary.update(status='stuck', slice=cp.slice)
                    CP.save(cfg.checkpoint_path, cp)
                    return _finish(cfg, summary, t0, clock)
            recs, repaired = writer.recover(cfg.output_path, cp.out_committed)
            for r in recs:
                cp.seen[r['record_key']] = int(r['index_time'])
            if recs:
                summary['notes'].append(f'uncommitted_recovered={len(recs)}')
            if repaired:
                summary['notes'].append('repair')
            cp.out_committed = writer.position(cfg.output_path)
            cp.in_progress = run_id
            CP.save(cfg.checkpoint_path, cp)
            source = make_source()
            user, roles = source.identity()
            if (user, tuple(sorted(roles))) != (cfg.expected_user, tuple(sorted(cfg.expected_roles))):
                raise IdentityError('unexpected search identity')
            scorer = Scorer(cfg.model_path, j2, feats)
            ev = Evidence(cfg, j5)
            deadline = t0 + C.TIME_BUDGET
            while True:
                end = min(int(now) - C.INDEX_LAG, cp.cp + cp.slice)
                if end <= cp.cp:
                    break
                start = cp.cp - C.OVERLAP
                try:
                    rows = source.fetch(start, end, start - C.LATE, end + C.AHEAD, now)
                except TooManyRows:
                    if cp.slice <= C.MIN_SLICE:
                        raise
                    cp.slice = max(C.MIN_SLICE, cp.slice // 2)
                    summary['notes'].append(f'slice={cp.slice}')
                    continue
                summary['fetched'] += len(rows)
                lines, batch = build_records(rows, cp, j2, scorer, ev, clock, summary, run_id, hashes)
                if lines:
                    cp.out_committed = writer.append_lines(cfg.output_path, lines)
                    summary['recorded'] += len(lines)
                cp.seen.update(batch)
                cp.cp = end
                cp.prune(end - C.OVERLAP - 60)
                CP.save(cfg.checkpoint_path, cp)
                summary['windows'].append({'start': start, 'end': end, 'rows': len(rows), 'new': len(batch)})
                if end >= int(now) - C.INDEX_LAG or time.monotonic() > deadline:
                    break
            summary['evidence'] = dict(ev.counts, computed=ev.computed)
            cp.in_progress, cp.crashes = None, 0
            cp.slice = min(C.SLICE, cp.slice * 2) if cp.slice < C.SLICE else cp.slice
            CP.save(cfg.checkpoint_path, cp)
            summary.update(status='ok', cp_after=cp.cp, slice=cp.slice)
        except integrity.IntegrityError as error:
            summary.update(status='integrity_fail', error=str(error))
        except CP.CheckpointError as error:
            summary.update(status='checkpoint_invalid', error=str(error))
            cp = None                                          # leave the bad file as it is
        except IdentityError as error:
            summary.update(status='identity_fail', error=str(error))
        except SourceError as error:
            summary.update(status='splunk_error', error=str(error))
        except TooManyRows as error:
            summary.update(status='too_many_rows', error=f'rows={error}')
        except OSError as error:
            summary.update(status='write_error', error=error.__class__.__name__)
        except Exception as error:                            # unexpected: stop this run, keep the checkpoint
            summary.update(status='error', error=error.__class__.__name__)
        if summary['status'] != 'ok' and cp is not None and cp.in_progress == run_id:
            try:                                               # handled failure: not a crash, position unchanged
                cp.in_progress = None
                CP.save(cfg.checkpoint_path, cp)
            except OSError:
                pass
        return _finish(cfg, summary, t0, clock)
    finally:
        lock.close()


def _finish(cfg, summary, t0, clock):
    status = summary['status']
    lags = summary.pop('_lags')
    peak, oom = _cgroup()
    summary.update(run_ended=int(clock()), exit_code=EXIT[status], lag_p95_s=_p95(lags), seconds=round(time.monotonic() - t0, 2),
                   peak_rss_mb=round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1), cgroup_memory_peak=peak,
                   oom_kill=oom)
    line = json.dumps(summary, ensure_ascii=False, separators=(',', ':'))
    try:
        writer.append_lines(cfg.runlog_path, [line])
    except OSError as error:
        log.error('runs.json write failed: %s', error.__class__.__name__)
        summary['exit_code'] = summary['exit_code'] or EXIT['write_error']
    msg = (f"run {summary['run_id']} status={status} windows={len(summary['windows'])} fetched={summary['fetched']} "
           f"recorded={summary['recorded']} excluded={summary['excluded_dummy']} already={summary['already_recorded']} "
           f"suspect={summary['suspect']} seconds={summary['seconds']}" + (f" error={summary['error']}" if 'error' in summary else ''))
    level = LEVEL.get(status, logging.ERROR)
    if level == logging.INFO and ('repair' in summary['notes'] or 'recovered' in summary
                                  or any(n.startswith('slice=') for n in summary['notes'])
                                  or summary.get('evidence', {}).get('omitted') or summary.get('evidence', {}).get('error')):
        level = logging.WARNING
    log.log(level, msg)
    return summary['exit_code']
