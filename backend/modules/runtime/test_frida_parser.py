"""Synthetic and optional real-capture tests; no device or network access."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from .frida_parser import parse_frida

PKG = 'org.example.app'

class FridaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def parse(self, text, doc=None):
        path = self.root / 'frida.txt'
        path.write_text(text, encoding='utf-8')
        report = None
        if doc is not None:
            report = self.root / 'report.json'
            report.write_text(json.dumps(doc), encoding='utf-8')
        return parse_frida(path, PKG, report)

    def test_script_message(self):
        r = self.parse('Loaded Frida Script - test_monitor\n')
        self.assertEqual(r['summary']['SCRIPT_LOAD_MESSAGE'], 1)
        self.assertEqual(r['parsed_api_invocations'], 0)

    def test_class_names_not_invocations(self):
        r = self.parse('android.telephony.SmsManager\nandroid.hardware.Camera\nandroid.hardware.Camera\n')
        self.assertEqual(r['summary']['QUALIFIED_IDENTIFIER'], 3)
        self.assertEqual(r['unique_qualified_identifiers'], 2)
        self.assertEqual(r['parsed_api_invocations'], 0)

    def test_diagnostics(self):
        r = self.parse('[Monitor] class not found\n[Monitor] ready\n')
        self.assertEqual(r['diagnostic_summary'], {'reported_unavailable': 1, 'other_message': 1})
        self.assertEqual(r['api_coverage'], 'unverified')

    def test_unknown_and_empty(self):
        r = self.parse('xY\nunknown format here\n\n')
        self.assertEqual(r['summary']['AMBIGUOUS_IDENTIFIER'], 1)
        self.assertEqual(r['summary']['UNCLASSIFIED'], 1)
        self.assertEqual(r['summary']['BLANK'], 1)
        self.assertEqual(self.parse('')['source_lines'], 0)

    def test_provenance(self):
        r = self.parse('android.util.Log\nandroid.util.Log\n')
        a, b = r['records']
        self.assertEqual(a['source_sha256'], hashlib.sha256((self.root / 'frida.txt').read_bytes()).hexdigest())
        self.assertEqual([a['source_line'], b['source_line']], [1, 2])
        self.assertNotEqual(a['evidence_id'], b['evidence_id'])
        self.assertIsNone(a['timestamp_raw'])

    def test_empty_api_export(self):
        r = self.parse('', {'package':PKG, 'frida_logs':True, 'apimon':{}, 'droidmon':{}})
        self.assertEqual(r['structured_api_status'], 'empty')
        self.assertTrue(r['dynamic_report']['frida_logs_flag'])
        self.assertEqual(r['api_coverage'], 'unverified')

    def test_nonempty_api_container_not_assumed_calls(self):
        r = self.parse('', {'package':PKG, 'apimon':{'unknown': [1,2]}, 'droidmon':{}})
        self.assertEqual(r['structured_api_status'], 'present_unparsed')
        self.assertEqual(r['dynamic_report']['api_fields']['apimon']['container_entries'], 1)
        self.assertEqual(r['parsed_api_invocations'], 0)

    def test_mismatched_package(self):
        with self.assertRaises(ValueError):
            self.parse('', {'package':'org.other.app'})

    def test_missing_report_and_fields(self):
        self.assertEqual(self.parse('')['structured_api_status'], 'not_supplied')
        self.assertEqual(self.parse('', {'package':PKG})['structured_api_status'], 'missing_or_empty')

    @unittest.skipUnless(os.environ.get('SPECTRE_FRIDA_BASELINE') and os.environ.get('SPECTRE_DYNAMIC_BASELINE'), 'Set both baseline environment variables')
    def test_real_baseline(self):
        r = parse_frida(os.environ['SPECTRE_FRIDA_BASELINE'], 'com.passportindex.visachecker', os.environ['SPECTRE_DYNAMIC_BASELINE'])
        self.assertEqual(r['source_lines'], 593)
        self.assertEqual(r['summary'], {'SCRIPT_LOAD_MESSAGE':3, 'INSTRUMENTATION_DIAGNOSTIC':16, 'QUALIFIED_IDENTIFIER':569, 'AMBIGUOUS_IDENTIFIER':5, 'UNCLASSIFIED':0, 'BLANK':0})
        self.assertEqual(r['diagnostic_summary'], {'reported_action':1, 'reported_unavailable':15})
        self.assertEqual(r['structured_api_status'], 'empty')
        self.assertEqual(r['parsed_api_invocations'], 0)
        self.assertEqual(r['dynamic_report']['runtime_dependency_entries'], 7)
        self.assertEqual(len(r['records']), 593)

if __name__ == '__main__':
    unittest.main(verbosity=2)
