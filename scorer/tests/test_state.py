"""Checkpoint, writer recovery, sources, logging."""
import io
import json
import logging
import os
import stat
import tempfile
import unittest

from common import raw_line, write_replay_csv  # noqa: F401
from scorer import checkpoint as CP
from scorer import config as C
from scorer import logfmt, sources, writer


class Checkpoint(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(dir=os.environ.get('FEML_TEST_TMP'))
        self.path = os.path.join(self.d, 'checkpoint.json')

    def test_roundtrip_and_mode(self):
        self.assertIsNone(CP.load(self.path))
        cp = CP.Checkpoint(cp=100, slice=600, seen={'fiveeyes_web:1:2': 99}, out_committed={'inode': 5, 'bytes': 10}, in_progress='r1')
        CP.save(self.path, cp)
        self.assertFalse(os.path.exists(self.path + '.tmp'))
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        back = CP.load(self.path)
        self.assertEqual(back.to_dict(), cp.to_dict())

    def test_corrupt(self):
        for text in ('{', '{"schema":"other"}', '{"schema":"fe-ml-cp/1","cp":"x"}', '[]'):
            open(self.path, 'w').write(text)
            with self.assertRaises(CP.CheckpointError):
                CP.load(self.path)

    def test_prune(self):
        cp = CP.Checkpoint(cp=0, slice=600, seen={'a': 10, 'b': 20, 'c': 30})
        cp.prune(20)
        self.assertEqual(cp.seen, {'b': 20, 'c': 30})


class Writer(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(dir=os.environ.get('FEML_TEST_TMP'))
        self.path = os.path.join(self.d, 'out.json')

    def rec(self, k):
        return json.dumps({'record_key': k, 'index_time': 1})

    def test_append_and_position(self):
        pos = writer.append_lines(self.path, [self.rec('a'), self.rec('b')])
        self.assertEqual(pos['bytes'], os.path.getsize(self.path))
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode) & ~0o640, 0)     # never wider than 0640
        self.assertEqual(writer.recover(self.path, pos), ([], False))

    def test_uncommitted_and_cut_line(self):
        pos = writer.append_lines(self.path, [self.rec('a')])
        writer.append_lines(self.path, [self.rec('b'), self.rec('c')])
        with open(self.path, 'ab') as h:
            h.write(b'{"record_key":"d","ind')                       # cut during a write
        recs, repaired = writer.recover(self.path, pos)
        self.assertEqual([r['record_key'] for r in recs], ['b', 'c'])
        self.assertTrue(repaired)
        self.assertTrue(open(self.path, 'rb').read().endswith(b'\n'))
        writer.append_lines(self.path, [self.rec('e')])
        lines = open(self.path, encoding='utf-8').read().splitlines()
        self.assertEqual(lines[-1], self.rec('e'))                    # the cut line stays closed on its own line
        recs2, repaired2 = writer.recover(self.path, pos)
        self.assertEqual([r['record_key'] for r in recs2], ['b', 'c', 'e'])
        self.assertFalse(repaired2)

    def test_rotation(self):
        pos = writer.append_lines(self.path, [self.rec('a')])
        writer.append_lines(self.path, [self.rec('b')])
        os.rename(self.path, self.path + '.1')
        writer.append_lines(self.path, [self.rec('c')])
        recs, _ = writer.recover(self.path, pos)
        self.assertEqual([r['record_key'] for r in recs], ['b', 'c'])


class Sources(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(dir=os.environ.get('FEML_TEST_TMP'))

    def test_replay_window_rules(self):
        delayed = next(f'9:{i}' for i in range(10000) if sources.visible_delay(f'9:{i}') > 0)
        self.assertTrue(60 <= sources.visible_delay(delayed) <= 110)
        plain, plain2 = [f'9:{i}' for i in range(10000) if sources.visible_delay(f'9:{i}') == 0][:2]
        rows = [{'epoch': 1000, 'it': 1000, 'cd': plain, '_raw': 'a'}, {'epoch': 1005, 'it': 1010, 'cd': delayed, '_raw': 'b'},
                {'epoch': 1019, 'it': 1020, 'cd': plain2, '_raw': 'c'}]
        f = os.path.join(self.d, 'r.csv')
        write_replay_csv(f, rows)
        src = sources.ReplaySource([f])
        self.assertEqual(src.identity(), ('replay', ('replay',)))
        get = lambda s, e, now, lo=0, hi=10 ** 10: [r['cd'] for r in src.fetch(s, e, lo, hi, now)]
        self.assertEqual(get(1000, 1020, 5000), [plain, delayed])          # start inclusive, end exclusive
        self.assertEqual(get(1000, 1030, 1025), [plain, plain2])           # the delayed row is not searchable yet
        self.assertEqual(get(1000, 1030, 5000, lo=1001, hi=1010), [delayed])  # event time bounds
        self.assertEqual(set(src.fetch(1000, 1001, 0, 10 ** 10, 5000)[0]), {'epoch', 'it', 'cd', 'index', 'host', 'raw'})

    def test_replay_missing_file(self):
        with self.assertRaises(sources.SourceError):
            sources.ReplaySource([os.path.join(self.d, 'nope.csv')])

    def test_export_parsing(self):
        line = lambda res, preview=False, msgs=None: json.dumps({'preview': preview, 'result': res, 'messages': msgs or []})
        r = lambda it, cd: {'epoch': '10.000', 'it': str(it), 'cd': cd, 'index': 'fiveeyes_web', 'host': 'h', '_raw': 'x'}
        rows = sources.parse_export_lines([line(r(5, '1:2')), '', line(r(9, '1:3'), preview=True), line(r(3, '1:1'))])
        self.assertEqual([(x['it'], x['cd']) for x in rows], [(3, '1:1'), (5, '1:2')])
        with self.assertRaises(sources.SourceError):
            sources.parse_export_lines([line(None, msgs=[{'type': 'WARN', 'text': 'x'}])])
        with self.assertRaises(sources.SourceError):
            sources.parse_export_lines([line(dict(r(1, '1:1'), index='other'))])
        with self.assertRaises(sources.TooManyRows):
            sources.parse_export_lines([line(r(i, f'1:{i}')) for i in range(4)], max_rows=3)

    def test_search_text(self):
        s = sources.build_search(100, 200)
        self.assertTrue(s.startswith('search index=fiveeyes_web sourcetype=access_combined _index_earliest=100 _index_latest=200 '))

    def test_token(self):
        old = os.environ.pop('CREDENTIALS_DIRECTORY', None)
        try:
            with self.assertRaises(sources.SourceError):
                sources.read_token()
            os.environ['CREDENTIALS_DIRECTORY'] = self.d
            with self.assertRaises(sources.SourceError):
                sources.read_token()
            open(os.path.join(self.d, 'splunk_token'), 'w').write('abc\n')
            self.assertEqual(sources.read_token(), 'abc')
        finally:
            os.environ.pop('CREDENTIALS_DIRECTORY', None)
            if old is not None:
                os.environ['CREDENTIALS_DIRECTORY'] = old


class Logging(unittest.TestCase):
    def test_journal_priority_and_redaction(self):
        d = tempfile.mkdtemp(dir=os.environ.get('FEML_TEST_TMP'))
        path = os.path.join(d, 'err.txt')
        with open(path, 'w') as stream:
            st = os.fstat(stream.fileno())
            os.environ['JOURNAL_STREAM'] = f'{st.st_dev}:{st.st_ino}'
            try:
                log = logfmt.setup(stream)
                log.error('bad Authorization: Bearer abc.def')
                log.warning('w')
                log.info('i')
            finally:
                os.environ.pop('JOURNAL_STREAM')
        lines = open(path).read().splitlines()
        self.assertEqual([l[:3] for l in lines], ['<3>', '<4>', '<6>'])
        self.assertNotIn('abc.def', lines[0])
        buf = io.StringIO()
        logfmt.setup(buf).error('plain')
        self.assertFalse(buf.getvalue().startswith('<'))


if __name__ == '__main__':
    unittest.main()
