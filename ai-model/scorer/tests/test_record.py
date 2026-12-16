import json
import os
import unittest

from common import FEML, DUMMY_UA, raw_line, tickets_functions  # noqa: F401  (common sets sys.path)
import sys
sys.path.insert(0, os.path.join(FEML, 'scripts'))
import j2_common  # noqa: E402

from scorer import record  # noqa: E402


class Parse(unittest.TestCase):
    def test_normal(self):
        p = record.parse(j2_common.REX, raw_line('10.10.10.102', 'GET', '/search.php?q=abc&page=2'))
        self.assertEqual((p['src'], p['method'], p['uri']), ('10.10.10.102', 'GET', '/search.php?q=abc&page=2'))

    def test_percent_encoding_kept_raw(self):
        uri = "/search.php?q=%27%20union%20select%201--&x=%25%32%37"
        self.assertEqual(record.parse(j2_common.REX, raw_line('203.0.113.7', 'GET', uri))['uri'], uri)

    def test_escaped_quote_in_uri(self):
        # Apache writes a quote inside the request as \" ; \S+ keeps it in the URI, the line still parses
        p = record.parse(j2_common.REX, raw_line('203.0.113.7', 'GET', '/a\\"b?x=1'))
        self.assertEqual(p['uri'], '/a\\"b?x=1')

    def test_escaped_quote_in_user_agent(self):
        p = record.parse(j2_common.REX, raw_line('203.0.113.7', 'GET', '/x', ua='Mozilla \\"quoted\\" agent'))
        self.assertEqual((p['method'], p['uri']), ('GET', '/x'))

    def test_space_in_request_line(self):
        # the URI ends at the first space (same rule as the J1/J4 extraction the model was trained on)
        p = record.parse(j2_common.REX, '203.0.113.7 - - [t] "GET /a b c HTTP/1.1" 400 0 "-" "ua"')
        self.assertEqual(p['uri'], '/a')

    def test_not_an_access_line(self):
        self.assertIsNone(record.parse(j2_common.REX, '[Sat Nov 07 04:51:07 2026] [error] something'))
        self.assertIsNone(record.parse(j2_common.REX, '203.0.113.7 - - [t] "-" 408 0 "-" "-"'))


class Dummy(unittest.TestCase):
    def p(self, ip, method, uri, ua):
        return record.parse(j2_common.REX, raw_line(ip, method, uri, ua=ua))

    def test_dummy(self):
        self.assertTrue(record.is_dummy(self.p('127.0.0.1', 'OPTIONS', '*', DUMMY_UA)))

    def test_not_dummy(self):
        for args in (('::1', 'OPTIONS', '*', DUMMY_UA), ('127.0.0.1', 'GET', '*', DUMMY_UA),
                     ('127.0.0.1', 'OPTIONS', '/', DUMMY_UA), ('10.0.0.1', 'OPTIONS', '*', DUMMY_UA),
                     ('127.0.0.1', 'OPTIONS', '*', 'curl/8')):
            self.assertFalse(record.is_dummy(self.p(*args)), args)
        self.assertFalse(record.is_dummy(None))


class Mask(unittest.TestCase):
    def check(self, uri, sensitive_names):
        path, _, query, _ = record.path_query(uri)
        pairs = [p.partition('=') for p in query.split('&')] if query else []
        for name, eq, val in pairs:
            if eq and record.decode_name(name) in sensitive_names:       # a bare name has no value to hide
                self.assertEqual(val, '***', uri)
        for secret in record.sensitive_values(uri.partition('?')[2]):
            self.assertNotIn(secret, query, uri)
        return path, query

    def test_j5_cases(self):
        cases = json.load(open(os.path.join(FEML, 'reports', 'j5', 'expected_fixed.json'), encoding='utf-8'))['가림_시험']
        self.assertEqual(len(cases), 9)
        for c in cases:
            path, query = self.check(c['uri'], set(c['sensitive']))
            names = [record.decode_name(p.partition('=')[0]) for p in query.split('&')]
            masked = {n for n, p in zip(names, query.split('&')) if p.endswith('=***')}
            self.assertEqual(masked, set(c['sensitive']), c['case'])
        p8, _ = self.check('/auth/cb?code=x&pwd=..%2F..%2Fetc%2Fpasswd', {'pwd'})
        self.assertEqual(p8, '/auth/cb')                      # 'auth' in the path is not a parameter

    def test_more(self):
        _, q = self.check('/x?pass%2577ord=hunter22&TOKEN=AbCdEf&a=1&password&token=', {'password', 'token'})
        self.assertEqual(q, 'pass%2577ord=***&TOKEN=***&a=1&password&token=***')
        _, q = self.check('/x?q=hello&page=2', set())
        self.assertEqual(q, 'q=hello&page=2')

    def test_sensitive_values_forms(self):
        forms = record.sensitive_values('password=%27%20OR%201%3D1&q=x')
        self.assertIn('%27%20OR%201%3D1', forms)
        self.assertIn("' OR 1=1", forms)
        self.assertNotIn('x', forms)


class Limits(unittest.TestCase):
    def test_path_and_query(self):
        for n, cut in ((512, False), (513, True), (5000, True)):
            path, pt, _, _ = record.path_query('/' + 'a' * (n - 1) + '?q=1')
            self.assertEqual((len(path), pt), (min(n, 512), cut))
        for n, cut in ((2000, False), (2001, True)):
            _, _, query, qt = record.path_query('/x?' + 'q=' + 'b' * (n - 2))
            self.assertEqual((len(query), qt), (min(n, 2000), cut))

    def test_masking_before_cut(self):
        _, _, query, qt = record.path_query('/x?' + 'a=' + 'b' * 1990 + '&token=' + 'S' * 50)
        self.assertTrue(qt)
        self.assertNotIn('S' * 5, query)

    def test_controls_removed(self):
        path, _, query, _ = record.path_query('/a\x01b​?q=x\x7fy‎')     # Cc and Cf characters
        self.assertEqual((path, query), ('/ab', 'q=xy'))


class EventKey(unittest.TestCase):
    def test_same_as_dashboard(self):
        make, pattern = tickets_functions()
        for epoch, raw in (('1795051666', raw_line('10.10.10.102', 'GET', '/')), ('1794027037.000', 'é 한글 raw'),
                           (1795051666.9, 'x')):
            key = record.make_event_key('fiveeyes_web', epoch, raw)
            self.assertEqual(key, make('fiveeyes_web', epoch, raw))
            self.assertTrue(pattern.fullmatch(key))


class Band(unittest.TestCase):
    def test_band(self):
        self.assertEqual([record.band(r) for r in (0, 29, 30, 37, 38, 100, None)], ['low', 'low', 'ref', 'ref', 'suspect', 'suspect', None])


if __name__ == '__main__':
    unittest.main()
