import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from .runtime_controller import build_runtime_bundle
from .mobsf_client import MobSFError

HASH = '83f0a308d7d2e8c5d281f1a0aa9b0283'
PKG = 'com.passportindex.visachecker'

class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.report = self.root/'report.json'
        self.report.write_text(json.dumps({'hash':HASH,'package':PKG,'apimon':{},'droidmon':{}}))
        self.http = self.root/'http.txt'
        self.http.write_text('========\nREQUEST\n========\nGET https://example.test/ HTTP/2.0\n\n=========\nRESPONSE\n=========\nHTTP/2.0 204\n')
        self.log = self.root/'logcat.txt'
        self.log.write_text(f'12-03 22:42:21.497 498 525 I ActivityManager: Start proc 4917:{PKG}/u0a168\n')
        self.frida = self.root/'frida.txt'
        self.frida.write_text('android.graphics.Bitmap\n')

    def build(self, **kwargs):
        return build_runtime_bundle(report_path=self.report,scan_hash=HASH,package=PKG,**kwargs)

    def test_full_bundle(self):
        r=self.build(http_path=self.http,logcat_path=self.log,frida_path=self.frida)
        self.assertEqual(r['summary']['http_requests'],1)
        self.assertEqual(r['summary']['process_starts'],1)
        self.assertEqual(r['summary']['frida_records'],1)
        self.assertEqual(r['summary']['execution_in_supplied_log'],'observed')
        self.assertFalse(r['live_session_execution_verified'])
        self.assertEqual(r['session_linkage'],'unverified')
        self.assertEqual(r['report']['report_identity'],'matched')
        self.assertFalse(r['isolation_verified'])

    def test_missing_collectors(self):
        r=self.build()
        self.assertIsNone(r['summary']['http_requests'])
        self.assertIsNone(r['summary']['process_starts'])
        self.assertIsNone(r['summary']['parsed_api_invocations'])
        self.assertEqual(r['coverage']['logcat'],'not_supplied')

    def test_empty_not_missing(self):
        self.http.write_text('')
        r=self.build(http_path=self.http)
        self.assertEqual(r['summary']['http_requests'],0)
        self.assertEqual(r['coverage']['http'],'parsed_input')

    def test_identity_before_parsing(self):
        self.report.write_text(json.dumps({'hash':'0'*32,'package':PKG}))
        with patch('backend.modules.runtime.runtime_controller.parse_capture') as p:
            with self.assertRaises(MobSFError): self.build(http_path=self.http)
            p.assert_not_called()

    def test_wrong_package(self):
        self.report.write_text(json.dumps({'hash':HASH,'package':'other.app'}))
        with self.assertRaises(MobSFError): self.build()

    def test_provenance(self):
        r=self.build(http_path=self.http,logcat_path=self.log,frida_path=self.frida)
        for key,path in [('report',self.report),('http',self.http),('logcat',self.log),('frida',self.frida)]:
            self.assertEqual(r['sources'][key]['sha256'],hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(r['components']['http']['observations'][0]['source_sha256'],r['sources']['http']['sha256'])

    def test_duplicate_input(self):
        with self.assertRaises(ValueError): self.build(http_path=self.http,logcat_path=self.http)

    def test_missing_path_is_error(self):
        with self.assertRaises(FileNotFoundError): self.build(http_path=self.root/'missing.txt')

    def test_changed_input_is_error(self):
        from .runtime_controller import parse_capture
        def mutate(path, package):
            result=parse_capture(path,package)
            path.write_text('changed')
            return result
        with patch('backend.modules.runtime.runtime_controller.parse_capture',side_effect=mutate):
            with self.assertRaises(ValueError): self.build(http_path=self.http)

    def test_real_baseline(self):
        names=('SPECTRE_DYNAMIC_BASELINE','SPECTRE_HTTP_BASELINE','SPECTRE_LOGCAT_BASELINE','SPECTRE_FRIDA_BASELINE')
        paths=[os.environ.get(n) for n in names]
        if not all(paths): self.skipTest('Set all four baseline paths')
        r=build_runtime_bundle(report_path=paths[0],scan_hash=HASH,package=PKG,http_path=paths[1],logcat_path=paths[2],frida_path=paths[3])
        s=r['summary']
        self.assertEqual((s['http_requests'],s['http_responses'],s['http_hosts']),(69,69,4))
        self.assertEqual((s['process_starts'],s['activity_displays'],s['native_crashes']),(5,4,1))
        self.assertEqual((s['frida_records'],s['structured_api_status'],s['parsed_api_invocations']),(593,'empty',0))
        self.assertEqual(s['execution_in_supplied_log'],'observed')
        self.assertEqual(r['session_linkage'],'unverified')

if __name__=='__main__':
    unittest.main(verbosity=2)
