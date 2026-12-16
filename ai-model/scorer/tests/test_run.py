"""run_once end to end with the replay source, in process: first start, windows, overlap dedup, every failure path,
crash recovery (a BaseException stands in for a kill: run_once handles Exception only), evidence filtering and cap."""
import fcntl
import hashlib
import json
import os
import tempfile
import unittest
from unittest import mock

from common import DUMMY_UA, dev_cfg, raw_line, tickets_functions, write_replay_csv
from scorer import checkpoint as CP
from scorer import config as C
from scorer import evidence, run, writer
from scorer.sources import ReplaySource, SourceError

T = 1795400000
ATTACK = "/search.php?q=%27%20union%20select%201,2,3--"


class Crash(BaseException):
    pass


def rows_fixture():
    rows = []
    for i in range(10):
        rows.append({'epoch': T + i * 5, 'it': T + i * 5 + 1, 'cd': f'19:{100 + i}', '_raw': raw_line('10.10.10.102', 'GET', f'/notices.php?id={i}')})
    rows.append({'epoch': T + 7, 'it': T + 8, 'cd': '19:200', '_raw': raw_line('127.0.0.1', 'OPTIONS', '*', ua=DUMMY_UA)})
    rows.append({'epoch': T + 9, 'it': T + 9, 'cd': '19:201', '_raw': raw_line('127.0.0.1', 'OPTIONS', '*', ua=DUMMY_UA)})
    rows.append({'epoch': T + 11, 'it': T + 12, 'cd': '19:300', '_raw': '10.0.0.9 - - [t] "-" 408 0 "-" "-"'})      # parse_fail
    rows.append({'epoch': T + 20, 'it': T + 21, 'cd': '19:400', '_raw': raw_line('10.10.10.101', 'GET', ATTACK)})
    rows.append({'epoch': T + 21, 'it': T + 21, 'cd': '19:401', '_raw': raw_line('10.10.10.101', 'GET', '/x.php?password=hunter22&q=1')})
    return rows


class RunBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(dir=os.environ.get('FEML_TEST_TMP'))
        self.cfg = dev_cfg(self.tmp)
        self.csv = os.path.join(self.tmp, 'replay.csv')
        write_replay_csv(self.csv, rows_fixture())

    def go(self, now, cfg=None, source=None):
        cfg = cfg or self.cfg
        make = source or (lambda: ReplaySource([self.csv], delays=False))
        return run.run_once(cfg, make, clock=lambda: now)

    def out(self):
        """Valid JSON lines only (a line cut by a crash is checked separately)."""
        p = self.cfg.output_path
        if not os.path.exists(p):
            return []
        recs = []
        for line in open(p, encoding='utf-8'):
            try:
                recs.append(json.loads(line))
            except ValueError:
                pass
        return recs

    def runs(self):
        return [json.loads(l) for l in open(self.cfg.runlog_path, encoding='utf-8')]

    def cp_sha(self):
        return hashlib.sha256(open(self.cfg.checkpoint_path, 'rb').read()).hexdigest()


class Normal(RunBase):
    def test_first_start_then_windows_then_overlap(self):
        self.assertEqual(self.go(T - 30), 0)                      # first start: initialize, no backfill
        self.assertEqual(self.runs()[-1]['notes'], ['initialized'])
        self.assertEqual(self.out(), [])
        self.assertEqual(self.go(T + 120), 0)
        r = self.runs()[-1]
        self.assertEqual((r['status'], r['fetched'], r['excluded_dummy'], r['recorded'], r['parse_fail']), ('ok', 15, 2, 13, 1))
        self.assertEqual(sorted(r['excluded_cds']), ['19:200', '19:201'])
        self.assertEqual(self.go(T + 180), 0)                     # overlap re-reads, nothing new
        r = self.runs()[-1]
        self.assertEqual((r['recorded'], r['excluded_dummy']), (0, 0))
        self.assertGreater(r['already_recorded'], 0)
        out = self.out()
        self.assertEqual(len(out), 13)
        self.assertEqual(len({o['record_key'] for o in out}), 13)
        make, pattern = tickets_functions()
        raw = {x['cd']: x for x in rows_fixture()}
        for o in out:
            self.assertEqual(o['event_key'], make('fiveeyes_web', raw[o['cd']]['epoch'], raw[o['cd']]['_raw']))
            self.assertTrue(pattern.fullmatch(o['event_key']))
            self.assertEqual(o['band'], None if o['risk'] is None else ('suspect' if o['risk'] >= 38 else 'ref' if o['risk'] >= 30 else 'low'))
            if o['risk'] is None or o['risk'] < 38:
                self.assertEqual((o['evidence'], o['evidence_status']), ([], 'n/a'))
            else:
                self.assertLessEqual(set(o['evidence_kinds']), {'location', 'keyword', 'ext'})
                self.assertLessEqual(len(o['evidence']), 3)
                self.assertIn(o['evidence_status'], ('ok', 'none_shown'))
                if o['evidence']:
                    self.assertEqual(o['evidence_note'], '참고용')
                for text in o['evidence']:
                    for hidden in ('문자 조각', '인코딩', '디코딩'):
                        self.assertNotIn(hidden, text)
        pw = next(o for o in out if o['cd'] == '19:401')
        self.assertEqual(pw['query'], 'password=***&q=1')
        self.assertNotIn('hunter22', json.dumps(out, ensure_ascii=False))
        attack = next(o for o in out if o['cd'] == '19:400')
        self.assertGreaterEqual(attack['risk'], 38)

    def test_zero_event_runs_write_a_line(self):
        self.go(T - 300)
        for k in range(3):
            self.go(T - 240 + 60 * k)
        rs = self.runs()
        self.assertEqual(len(rs), 4)
        self.assertTrue(all(r['status'] == 'ok' and r['recorded'] == 0 for r in rs))


class Failures(RunBase):
    def setUp(self):
        super().setUp()
        self.go(T - 30)
        self.before = self.cp_sha()

    def assert_unchanged(self, status, code, rc):
        self.assertEqual(rc, code)
        self.assertEqual(self.runs()[-1]['status'], status)
        self.assertEqual(self.runs()[-1]['exit_code'], code)
        self.assertEqual(self.cp_sha(), self.before)
        self.assertEqual(self.out(), [])

    def test_source_error(self):
        def bad():
            raise SourceError('HTTP 503')
        self.assert_unchanged('splunk_error', 1, self.go(T + 120, source=bad))
        self.assertEqual(self.go(T + 180), 0)                         # recovers, nothing missed
        self.assertEqual(len(self.out()), 13)

    def test_fetch_error(self):
        class Bad(ReplaySource):
            def fetch(self, *a):
                raise SourceError('search message WARN')
        self.assert_unchanged('splunk_error', 1, self.go(T + 120, source=lambda: Bad([self.csv], delays=False)))

    def test_lock_held(self):
        with open(os.path.join(self.cfg.state_dir, 'run.lock'), 'a') as h:
            fcntl.flock(h, fcntl.LOCK_EX)
            self.assert_unchanged('locked', 0, self.go(T + 120))

    def test_integrity(self):
        exp = json.load(open(self.cfg.expect_path))
        for change in ('model', 'python', 'sklearn'):
            bad = json.loads(json.dumps(exp))
            if change == 'model':
                bad['files']['model'] = '0' * 64
            else:
                bad['versions'][change] = '0.0.0'
            path = os.path.join(self.tmp, f'expect_{change}.json')
            json.dump(bad, open(path, 'w'))
            cfg = dev_cfg(self.tmp, FEML_EXPECT_PATH=path)
            self.assert_unchanged('integrity_fail', 2, self.go(T + 120, cfg=cfg, source=lambda: 1 / 0))

    def test_identity(self):
        cfg = dev_cfg(self.tmp, FEML_SPLUNK_USER='soc_api')
        self.assertEqual(self.go(T + 120, cfg=cfg), 3)
        self.assertEqual(self.runs()[-1]['status'], 'identity_fail')
        self.assertEqual(CP.load(self.cfg.checkpoint_path).in_progress, None)
        self.assertEqual(self.out(), [])

    def test_corrupt_checkpoint(self):
        open(self.cfg.checkpoint_path, 'w').write('{broken')
        self.before = self.cp_sha()
        self.assert_unchanged('checkpoint_invalid', 5, self.go(T + 120))

    def test_too_many_rows_halves_slice(self):
        with mock.patch.object(C, 'MAX_ROWS', 4):
            rc = self.go(T + 120)
        r = self.runs()[-1]
        self.assertTrue(any(n.startswith('slice=') for n in r['notes']), r)
        self.assertIn(rc, (0, 4))

    def test_stuck(self):
        cp = CP.load(self.cfg.checkpoint_path)
        cp.in_progress, cp.crashes = 'old', 2
        CP.save(self.cfg.checkpoint_path, cp)
        self.assertEqual(self.go(T + 120), 6)
        self.assertEqual(self.runs()[-1]['status'], 'stuck')


class Crashes(RunBase):
    """A crash at each point, then normal runs: every row exactly once."""

    def setUp(self):
        super().setUp()
        self.go(T - 30)

    def finish_and_check(self, expect_repair=False):
        self.go(T + 120)
        self.go(T + 180)
        out = self.out()
        keys = [o['record_key'] for o in out]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(len(keys), 13)
        rs = self.runs()
        self.assertTrue(any('recovered' in r for r in rs))
        if expect_repair:
            self.assertTrue(any('repair' in r['notes'] for r in rs))

    def crash_on(self, target, attr, after_calls=0):
        calls = {'n': 0}
        real = getattr(target, attr)

        def wrapped(*a, **k):
            calls['n'] += 1
            if calls['n'] > after_calls:
                raise Crash()
            return real(*a, **k)
        return mock.patch.object(target, attr, wrapped)

    def test_after_write_before_checkpoint(self):
        with self.crash_on(CP, 'save', after_calls=1):              # 1st save = run marker, 2nd = window commit
            with self.assertRaises(Crash):
                self.go(T + 120)
        self.assertEqual(len(self.out()), 13)                         # written but not committed
        self.finish_and_check()

    def test_cut_write(self):
        real = writer._write_all

        def half(fd, data):
            real(fd, data[:len(data) // 2 + 7])
            raise Crash()
        with mock.patch.object(writer, '_write_all', half):
            with self.assertRaises(Crash):
                self.go(T + 120)
        self.finish_and_check(expect_repair=True)
        lines = open(self.cfg.output_path, encoding='utf-8').read().splitlines()
        bad = 0
        for l in lines:
            try:
                json.loads(l)
            except ValueError:
                bad += 1
        self.assertEqual(bad, 1)

    def test_checkpoint_tmp_only(self):
        with self.crash_on(CP, '_commit', after_calls=1):
            with self.assertRaises(Crash):
                self.go(T + 120)
        self.finish_and_check()

    def test_before_write(self):
        with self.crash_on(writer, 'append_lines', after_calls=0):
            with self.assertRaises(Crash):
                self.go(T + 120)
        self.assertEqual(self.out(), [])
        self.finish_and_check()


class Evidence(unittest.TestCase):
    def test_select_filters_families(self):
        res = {'location': {'label': 'q 값 1 union select'}, 'items': [
            {'label': "SQL 구문(union select, ' or ' 등)"}, {'label': '문자 조각 "un"(q 값 안)'}, {'label': '퍼센트 인코딩 6글자'},
            {'label': '확장자 종류: PHP'}, {'label': '요청 방식: GET'}, {'label': '작은따옴표 \' 1개'}]}
        import j5_explain
        items, kinds = evidence.select(res, set(j5_explain.K_LABEL.values()))
        self.assertEqual(kinds, ['location', 'keyword', 'ext'])
        self.assertEqual(items[2], '확장자 종류: PHP')

    def test_scrub(self):
        self.assertEqual(evidence.scrub(['password 값 hunter22'], {'hunter22'}), ['password 값 ***'])

    def test_cap_cache_and_below_threshold(self):
        tmp = tempfile.mkdtemp(dir=os.environ.get('FEML_TEST_TMP'))
        cfg = dev_cfg(tmp, FEML_EXPLAIN_CAP='1')
        import j5_explain
        ev = evidence.Evidence(cfg, j5_explain)
        self.assertEqual(ev.get('GET', '/', 10), ([], [], 'n/a'))
        a = ev.get('GET', ATTACK, ev._explainer().explain('GET', ATTACK)['risk'])
        self.assertIn(a[2], ('ok', 'none_shown'))
        b = ev.get('GET', ATTACK, ev._explainer().explain('GET', ATTACK)['risk'])
        self.assertEqual(a, b)                                        # cached, not counted again
        self.assertEqual(ev.computed, 1)
        self.assertEqual(ev.get('GET', '/etc/passwd?file=../../etc/passwd', 99)[2], 'omitted')
        self.assertEqual(ev.get('GET', '/y', 50)[2], 'omitted')


if __name__ == '__main__':
    unittest.main()
