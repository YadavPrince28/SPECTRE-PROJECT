"""Staged M3 adapter tests, including optional real baseline."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from ..dynamic_analysis_v4 import analyze_dynamic
from .test_runtime_assessment import fixture, PACKAGE


class TestDynamicV4(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bundle = self.root / 'bundle.json'; self.static = self.root / 'static.json'; self.apk = self.root / 'fixture.apk'
        # Bytes stand in for an APK only for file-hash tests; never executed.
        self.apk.write_bytes(b'unit test identity fixture')
        self.md5 = hashlib.md5(self.apk.read_bytes(), usedforsecurity=False).hexdigest()
        self.sha = hashlib.sha256(self.apk.read_bytes()).hexdigest()
        self.b = fixture(); self.b['report']['hash'] = self.md5
        self.s = dict(md5=self.md5, sha256=self.sha, package_name=PACKAGE)
        self.save()
    def save(self):
        self.bundle.write_text(json.dumps(self.b)); self.static.write_text(json.dumps(self.s))
    def run_adapter(self, **kwargs):
        return analyze_dynamic(runtime_bundle=self.bundle, static_report=self.static, **kwargs)
    def test_import_without_apk(self):
        r=self.run_adapter(); self.assertIsNone(r['apk_sha256']); self.assertEqual(r['identity']['apk_file_hashes'],'not_checked')
    def test_apk_hashes(self):
        r=self.run_adapter(apk_path=self.apk); self.assertEqual(r['apk_sha256'],self.sha); self.assertEqual(r['identity']['apk_file_hashes'],'matched')
    def test_wrong_apk(self):
        self.apk.write_bytes(b'other'); self.assertRaises(ValueError,self.run_adapter,apk_path=self.apk)
    def test_wrong_static_hash(self):
        self.s['md5']='a'*32; self.save(); self.assertRaises(ValueError,self.run_adapter)
    def test_wrong_static_package(self):
        self.s['package_name']='other.app'; self.save(); self.assertRaises(ValueError,self.run_adapter)
    def test_pipeline_package_mismatch(self):
        self.assertRaises(ValueError,self.run_adapter,static_result={'package_name':'other.app'})
    def test_no_live_fallback(self):
        self.assertRaises(ValueError,analyze_dynamic,self.apk)
        self.assertRaises(ValueError,self.run_adapter,force_fresh=True)
    def test_no_false_score(self):
        r=self.run_adapter(); self.assertIsNone(r['dynamic_risk_score']); self.assertIsNone(r['execution_confidence']); self.assertFalse(r['legacy_scoring_compatible']); self.assertEqual(r['verdict'],'NOT_ASSESSED')
    def test_historical_evidence_not_live(self):
        cb=Mock()
        with patch('socket.socket',side_effect=AssertionError('network forbidden')), patch('subprocess.Popen',side_effect=AssertionError('process forbidden')):
            r=self.run_adapter(telemetry_callback=cb)
        cb.assert_not_called(); self.assertEqual(r['mitm_console'],[]); self.assertEqual(r['historical_http_records'][0]['status_code'],200)
        self.assertEqual(r['historical_http_records'][0]['request_line'],4)
    def test_missing_http_not_zero(self):
        self.b['components']['http']=None; self.b['sources']['http']=None; self.save(); r=self.run_adapter()
        self.assertIsNone(r['historical_http_records']); self.assertIsNone(r['runtime_summary']['http_requests'])
    def test_assessment_recomputed(self):
        r=self.run_adapter(); self.assertEqual(r['runtime_summary']['native_crashes'],1); self.assertEqual(r['runtime_summary']['http_requests'],1)
    def test_bad_record_rejected(self):
        self.b['components']['http']['observations'][0]['source_sha256']='0'*64; self.save(); self.assertRaises(ValueError,self.run_adapter)
    def test_no_session_claim(self):
        self.b['isolation_verified']=True; self.b['session_linkage']='verified'; self.save(); r=self.run_adapter()
        self.assertFalse(r['isolation_verified']); self.assertFalse(r['live_execution_verified']); self.assertEqual(r['session_linkage'],'unverified')
    @unittest.skipUnless(os.environ.get('SPECTRE_RUNTIME_BASELINE') and os.environ.get('SPECTRE_STATIC_BASELINE'),'Set runtime and static baseline paths')
    def test_real_baseline(self):
        r=analyze_dynamic(runtime_bundle=os.environ['SPECTRE_RUNTIME_BASELINE'],static_report=os.environ['SPECTRE_STATIC_BASELINE'])
        for k,v in {'http_requests':69,'http_responses':69,'http_hosts':4,'process_starts':5,'activity_displays':4,'native_crashes':1,'frida_records':593,'finding_count':7}.items(): self.assertEqual(r['runtime_summary'][k],v,k)
        self.assertIsNone(r['dynamic_risk_score']); self.assertEqual(len(r['historical_http_records']),69)


if __name__ == '__main__': unittest.main(verbosity=2)
