"""Offline pipeline tests; optional genuine baseline regression."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from ...pipeline_v4 import calculate_final_score, run_pipeline
from .test_runtime_assessment import fixture, PACKAGE


class TestPipelineV4(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.apk = self.root / 'fixture.apk'
        self.apk.write_bytes(b'identity test bytes; never executed')
        self.bundle = self.root / 'bundle.json'
        self.static = self.root / 'static.json'
        self.md5 = hashlib.md5(self.apk.read_bytes(), usedforsecurity=False).hexdigest()
        self.sha = hashlib.sha256(self.apk.read_bytes()).hexdigest()
        self.b = fixture()
        self.b['report']['hash'] = self.md5
        self.s = {'md5': self.md5, 'sha256': self.sha, 'package_name': PACKAGE}
        self.save()

    def save(self):
        self.bundle.write_text(json.dumps(self.b), encoding='utf-8')
        self.static.write_text(json.dumps(self.s), encoding='utf-8')

    def run_v4(self, **kwargs):
        return run_pipeline(runtime_bundle=self.bundle, static_report=self.static, **kwargs)

    def test_partial_not_complete_assessment(self):
        r = self.run_v4()
        self.assertEqual(r['status'], 'partial')
        self.assertEqual(r['processing_status'], 'complete')
        self.assertEqual(r['dynamic']['runtime_summary']['native_crashes'], 1)

    def test_missing_risk_preserved(self):
        r = self.run_v4()['final_score']
        self.assertIsNone(r['score'])
        self.assertIsNone(r['malicious_probability'])
        self.assertEqual(r['verdict'], 'NOT_ASSESSED')
        self.assertEqual(r['triage_tier'], 'UNASSESSED')
        self.assertTrue(all(v is None for v in r['component_scores'].values()))

    def test_legacy_scores_not_consumed(self):
        r = calculate_final_score({'static': {'package_name': 'com.sbi.fake', 'permission_risk': 100}, 'dynamic': {'dynamic_risk_score': 99}, 'genai': {'genai_score': 100}})
        self.assertIsNone(r['score'])
        self.assertNotEqual(r['triage_tier'], 'CLEAN')

    def test_no_bank_authenticity_override(self):
        r = self.run_v4()
        self.assertEqual(r['static']['authenticity_status'], 'not_assessed')
        self.assertNotIn('authenticity', r['static'])

    def test_mobSF_security_score_not_risk(self):
        self.s['appsec'] = {'security_score': 89}
        self.save()
        r = self.run_v4()
        self.assertIsNone(r['static']['permission_risk'])

    def test_other_modules_not_run(self):
        r = self.run_v4()
        for key in ('behavioral', 'social', 'genai'):
            self.assertEqual(r[key]['status'], 'not_run')
        self.assertEqual(r['static']['status'], 'imported_identity_only')

    def test_missing_bundle_rejected_before_work(self):
        with patch('backend.pipeline_v4.analyze_dynamic') as fn:
            with self.assertRaises(ValueError): run_pipeline(self.apk)
            fn.assert_not_called()

    def test_identity_mismatch_rejected(self):
        self.s['package_name'] = 'wrong.example'
        self.save()
        with self.assertRaises(ValueError): self.run_v4()

    def test_optional_apk_hash(self):
        r = self.run_v4(apk_path=self.apk)
        self.assertEqual(r['static']['apk_file_hashes'], 'matched')
        self.apk.write_bytes(b'wrong sample')
        with self.assertRaises(ValueError): self.run_v4(apk_path=self.apk)

    def test_no_live_activity_or_callback(self):
        cb = Mock()
        with patch('socket.socket', side_effect=AssertionError('No network')), patch('subprocess.Popen', side_effect=AssertionError('No process')):
            r = self.run_v4(telemetry_callback=cb)
        cb.assert_not_called()
        self.assertEqual(r['dynamic']['mitm_console'], [])
        self.assertFalse(r['dynamic']['live_execution_verified'])

    def test_incompatible_adapter_rejected(self):
        with patch('backend.pipeline_v4.analyze_dynamic', return_value={'dynamic_risk_score': 0}):
            with self.assertRaises(ValueError): self.run_v4()

    def test_findings_and_provenance_preserved(self):
        r = self.run_v4()
        self.assertTrue(r['dynamic']['findings'])
        self.assertTrue(all(f['evidence_refs'] for f in r['dynamic']['findings']))
        self.assertEqual(r['dynamic']['session_linkage'], 'unverified')

    @unittest.skipUnless(os.getenv('SPECTRE_RUNTIME_BASELINE') and os.getenv('SPECTRE_STATIC_BASELINE'), 'Set runtime and static baseline paths')
    def test_actual_baseline(self):
        r = run_pipeline(runtime_bundle=os.environ['SPECTRE_RUNTIME_BASELINE'], static_report=os.environ['SPECTRE_STATIC_BASELINE'])
        s = r['dynamic']['runtime_summary']
        for k, v in {'http_requests':69,'http_responses':69,'http_hosts':4,'process_starts':5,'activity_displays':4,'native_crashes':1,'frida_records':593,'finding_count':7}.items():
            self.assertEqual(s[k], v, k)
        self.assertIsNone(r['final_score']['score'])
        self.assertEqual(r['genai']['status'], 'not_run')


if __name__ == '__main__':
    unittest.main(verbosity=2)
