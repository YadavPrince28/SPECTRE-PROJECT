import json
import os
import unittest
from pathlib import Path
from unittest.mock import Mock
import requests
from .mobsf_client import MobSFReportClient, MobSFError, validate_response, validate_report_identity
from .session_manager import AnalysisSession, State

HASH = '83f0a308d7d2e8c5d281f1a0aa9b0283'
PACKAGE = 'com.passportindex.visachecker'
REPORT = {'hash': HASH, 'package': PACKAGE, 'version': 'v4.6.5'}


class ContractTests(unittest.TestCase):
    def test_http_errors(self):
        for status in (302, 401, 403, 404, 422, 500):
            with self.subTest(status=status), self.assertRaises(MobSFError):
                validate_response('activity', status, {'status': 'ok'})

    def test_http_200_error_body(self):
        with self.assertRaises(MobSFError):
            validate_response('start', 200, {'error': 'sensitive error'})

    def test_wrong_body(self):
        for body in (None, [], {}, 'ok'):
            with self.subTest(body=body), self.assertRaises(MobSFError):
                validate_response('start', 200, body)

    def test_status_required(self):
        for operation in ('activity', 'stop'):
            with self.assertRaises(MobSFError):
                validate_response(operation, 200, {'message': 'done'})

    def test_identity(self):
        self.assertEqual(validate_report_identity(REPORT, HASH, PACKAGE), REPORT)
        for wrong in ({**REPORT, 'hash': '0'*32}, {**REPORT, 'package': 'wrong.app'}):
            with self.assertRaises(MobSFError):
                validate_report_identity(wrong, HASH, PACKAGE)

    def test_successful_fetch(self):
        transport = Mock()
        transport.post.return_value.status_code = 200
        transport.post.return_value.json.return_value = REPORT
        client = MobSFReportClient('http://127.0.0.1:8080', 'fake-key', transport)
        self.assertEqual(client.fetch_dynamic_report(HASH, PACKAGE), REPORT)
        transport.post.assert_called_once_with('http://127.0.0.1:8080/api/v1/dynamic/report_json',
            headers={'Authorization': 'fake-key'}, data={'hash': HASH}, timeout=(5,45), allow_redirects=False)

    def test_nonlocal_url(self):
        for url in ('https://example.test', 'http://localhost@example.test', 'http://localhost:8080/api'):
            with self.assertRaises(ValueError):
                MobSFReportClient(url, 'fake-key')

    def test_timeout_sanitized(self):
        transport = Mock()
        transport.post.side_effect = requests.Timeout('fake-key')
        client = MobSFReportClient('http://localhost:8080', 'fake-key', transport)
        with self.assertRaises(MobSFError) as cm:
            client.fetch_dynamic_report(HASH, PACKAGE)
        self.assertNotIn('fake-key', str(cm.exception))

    def test_invalid_json(self):
        transport = Mock()
        transport.post.return_value.status_code = 200
        transport.post.return_value.json.side_effect = ValueError('invalid')
        with self.assertRaises(MobSFError):
            MobSFReportClient('http://localhost:8080','fake',transport).fetch_dynamic_report(HASH, PACKAGE)

    def test_real_report(self):
        path = os.environ.get('SPECTRE_DYNAMIC_BASELINE')
        if not path:
            self.skipTest('SPECTRE_DYNAMIC_BASELINE not set')
        report = json.loads(Path(path).read_text(encoding='utf-8-sig'))
        self.assertEqual(validate_report_identity(report,HASH,PACKAGE)['version'], 'v4.6.5')
        self.assertTrue(report['frida_logs'])
        self.assertEqual(report['apimon'], {})


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.s = AnalysisSession(HASH, PACKAGE)

    def test_normal_sequence(self):
        for op, body in [('start', {'context':'test'}), ('activity', {'status':'ok'}),
                         ('stop', {'status':'ok'}), ('report', REPORT)]:
            self.s.record_response(op,200,body)
        self.assertEqual(self.s.state, State.REPORT_RETRIEVED)
        self.assertFalse(self.s.snapshot()['execution_verified'])
        self.assertEqual(self.s.snapshot()['report_freshness'], 'unverified')
        self.assertEqual(len(self.s.history),4)

    def test_invalid_stop(self):
        with self.assertRaises(MobSFError): self.s.record_response('stop',200,{'status':'ok'})
        self.assertEqual(self.s.state,State.NEW)

    def test_failed_start_blocks_more(self):
        with self.assertRaises(MobSFError): self.s.record_response('start',500,{'error':'failed'})
        self.assertEqual(self.s.state,State.UNCERTAIN)
        with self.assertRaises(MobSFError): self.s.check_allowed('start')

    def test_timeout_uncertain(self):
        self.s.record_transport_failure('start')
        self.assertEqual(self.s.state,State.UNCERTAIN)
        self.assertEqual(self.s.history[-1]['outcome'],'transport_failure')

    def test_failed_report_can_retry_read(self):
        self.s.record_response('start',200,{'context':'test'})
        self.s.record_response('stop',200,{'status':'ok'})
        with self.assertRaises(MobSFError):
            self.s.record_response('report',200,{**REPORT,'hash':'0'*32})
        self.assertEqual(self.s.state, State.STOP_ACCEPTED)
        self.s.record_response('report',200,REPORT)
        self.assertEqual(self.s.state,State.REPORT_RETRIEVED)

    def test_duplicate_start(self):
        self.s.record_response('start',200,{'context':'test'})
        with self.assertRaises(MobSFError): self.s.check_allowed('start')


if __name__ == '__main__': unittest.main(verbosity=2)
