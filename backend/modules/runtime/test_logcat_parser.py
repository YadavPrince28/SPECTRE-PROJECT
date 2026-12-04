"""Offline unit and optional real-capture regression tests."""
import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from .logcat_parser import parse_logcat

PKG = 'org.example.app'

def row(tag, msg, pid=498):
    return f'12-03 22:42:21.497 {pid} 525 I {tag}: {msg}'

class ParserTests(unittest.TestCase):
    def parse(self, *lines):
        with TemporaryDirectory() as d:
            p = Path(d)/'logcat.txt'
            p.write_text('\n'.join(lines), encoding='utf-8')
            result = parse_logcat(p, PKG)
            self.assertEqual(result['source_sha256'], hashlib.sha256(p.read_bytes()).hexdigest())
            return result
    def test_process_pid_and_exact_package(self):
        r = self.parse(row('ActivityManager',f'Start proc 4917:{PKG}/u0a168'),row('ActivityManager',f'Start proc 12:{PKG}.other/u0a1'),row('ActivityManager',f'Start proc 13:com.android.webview/u0a1 for {{{PKG}/Activity}}'),row('ActivityManager',f'Start proc 14:{PKG}:remote/u0a1'))
        self.assertEqual(r['summary']['PROCESS_START'],2)
        self.assertEqual(r['events'][0]['target_pid'],4917)
        self.assertEqual(r['events'][0]['reporter_pid'],498)
        self.assertEqual(r['events'][0]['source_line'],1)
        self.assertEqual(r['execution_status'],'observed')
    def test_display(self):
        r=self.parse(row('ActivityTaskManager',f'Displayed {PKG}/.MainActivity: +2s394ms'))
        self.assertEqual(r['summary']['ACTIVITY_DISPLAYED'],1)
        self.assertIsNone(r['events'][0]['target_pid'])
        self.assertEqual(r['events'][0]['details']['startup_duration_raw'],'+2s394ms')
    def test_stop_kill_death_not_crashes(self):
        r=self.parse(row('ActivityManager',f'Force stopping {PKG} appid=10001'),row('ActivityManager',f'Killing 12:{PKG}/u0a1 (adj 0): stop'),row('ActivityManager',f'Process {PKG} (pid 12) has died: TOP'))
        for k in ('FORCE_STOP','PROCESS_KILL','PROCESS_DIED'): self.assertEqual(r['summary'][k],1)
        self.assertEqual(r['summary']['NATIVE_CRASH'],0)
        self.assertEqual(r['summary']['JAVA_CRASH'],0)
        self.assertEqual(r['execution_status'],'unverified')
    def test_native_crash_correlates_identity(self):
        r=self.parse(row('libc','Fatal signal 11 (SIGSEGV) in tid 12',12),row('DEBUG',f'pid: 12, tid: 12, name: app >>> {PKG} <<<',44),row('DEBUG','signal 11 (SIGSEGV), code 1',44),row('DEBUG','signal 11 (SIGSEGV), code 1',44))
        self.assertEqual(r['summary']['NATIVE_CRASH'],1)
        e=r['events'][0]; self.assertEqual(e['target_pid'],12);self.assertEqual(e['reporter_pid'],44);self.assertEqual(e['supporting_lines'],[3])
    def test_unrelated_or_incomplete_native_crash(self):
        r=self.parse(row('DEBUG','pid: 12, tid: 12, name: app >>> org.example.other <<<',44),row('DEBUG','signal 11 (SIGSEGV)',44),row('DEBUG',f'pid: 12, tid: 12, name: app >>> {PKG} <<<',44),row('DEBUG','signal 11 (SIGSEGV)',45))
        self.assertEqual(r['summary']['NATIVE_CRASH'],0);self.assertTrue(r['warnings'])
    def test_java_crash(self):
        r=self.parse(row('AndroidRuntime','FATAL EXCEPTION: main',12),row('AndroidRuntime',f'Process: {PKG}, PID: 12',12),row('AndroidRuntime','FATAL EXCEPTION: main',13),row('AndroidRuntime','Process: other.app, PID: 13',13))
        self.assertEqual(r['summary']['JAVA_CRASH'],1)
        self.assertEqual(r['events'][0]['supporting_lines'],[2])
    def test_anr(self):
        r=self.parse(row('ActivityManager',f'ANR in {PKG} (.MainActivity)'),row('ActivityManager',f'ANR in {PKG}.other'))
        self.assertEqual(r['summary']['ANR'],1)
    def test_empty_or_unsupported(self):
        r=self.parse('invalid log', '--------- beginning of kernel')
        self.assertEqual(r['execution_status'],'unverified');self.assertTrue(r['warnings']);self.assertEqual(r['events'],[])
    @unittest.skipUnless(os.environ.get('SPECTRE_LOGCAT_BASELINE'),'set SPECTRE_LOGCAT_BASELINE for real-capture regression')
    def test_real_capture(self):
        r=parse_logcat(os.environ['SPECTRE_LOGCAT_BASELINE'],'com.passportindex.visachecker')
        self.assertEqual(r['summary'],{'PROCESS_START':5,'ACTIVITY_DISPLAYED':4,'FORCE_STOP':5,'PROCESS_KILL':3,'PROCESS_DIED':1,'NATIVE_CRASH':1,'JAVA_CRASH':0,'ANR':0})
        crash=next(e for e in r['events'] if e['event_type']=='NATIVE_CRASH')
        self.assertEqual(crash['target_pid'],5448);self.assertEqual(crash['details']['signal'],'SIGSEGV');self.assertEqual(crash['source_line'],19250)

if __name__=='__main__': unittest.main(verbosity=2)
