"""Unit and optional local baseline regression tests."""
import copy
import json
import os
from pathlib import Path
import unittest
from .runtime_assessment import assess_bundle, assess_file

PACKAGE = 'org.example.app'
DIGESTS = {'report':'a'*64,'http':'b'*64,'logcat':'c'*64,'frida':'d'*64}


def fixture():
    def item(role, eid, **kwargs):
        return dict(evidence_id=eid, source_sha256=DIGESTS[role], **kwargs)
    return {'schema_version':'spectre.runtime.bundle.v1','mode':'offline_import',
            'report':{'report_identity':'matched','hash':'e'*32,'package':PACKAGE},
            'sources':{k:{'sha256':v} for k,v in DIGESTS.items()},
            'summary':{'http_requests':999,'native_crashes':999},
            'components':{
                'http':{'schema_version':'spectre.http.v1','target_package':PACKAGE,'source':{'sha256':DIGESTS['http']},'warnings':[],
                        'observations':[item('http','h1',request_line=4,response_line=8,method='GET',host='example.test',status_code=200,response_state='recorded',attribution='package_header_match_unverified')]},
                'logcat':{'schema_version':'spectre.lifecycle.v1','package':PACKAGE,'source_sha256':DIGESTS['logcat'],'warnings':[],
                          'events':[item('logcat','l1',source_line=10,package=PACKAGE,event_type='PROCESS_START'),item('logcat','l2',source_line=12,package=PACKAGE,event_type='NATIVE_CRASH')]},
                'frida':{'schema_version':'spectre.frida.v1','package':PACKAGE,'source_sha256':DIGESTS['frida'],'warnings':['API coverage unverified'], 'structured_api_status':'empty',
                         'records':[item('frida','f1',source_line=1,package_context=PACKAGE,record_type='QUALIFIED_IDENTIFIER')]}}}


class TestAssessment(unittest.TestCase):
    def test_counts_derived_not_trusted(self):
        a=assess_bundle(fixture()); self.assertEqual(a['summary']['http_requests'],1); self.assertEqual(a['summary']['native_crashes'],1)
    def test_evidence_refs(self):
        b=fixture(); a=assess_bundle(b); lookup={x['evidence_id']:x for role,key in [('http','observations'),('logcat','events'),('frida','records')] for x in b['components'][role][key]}
        for f in a['findings']:
            self.assertEqual(f['observation_count'],len(f['evidence_refs']))
            for ref in f['evidence_refs']:
                self.assertEqual(ref['source_sha256'],lookup[ref['evidence_id']]['source_sha256'])
    def test_missing_not_zero(self):
        b=fixture(); b['components']['http']=None; b['sources']['http']=None; a=assess_bundle(b); self.assertIsNone(a['summary']['http_requests']); self.assertEqual(a['coverage']['http']['state'],'not_supplied')
    def test_empty_not_missing(self):
        b=fixture(); b['components']['logcat']['events']=[]; a=assess_bundle(b); self.assertEqual(a['summary']['process_starts'],0); self.assertEqual(a['summary']['execution_in_supplied_log'],'unverified'); self.assertEqual(a['coverage']['logcat']['state'],'parsed_empty')
    def test_digest_mismatch(self):
        b=fixture(); b['components']['http']['observations'][0]['source_sha256']='0'*64
        with self.assertRaises(ValueError): assess_bundle(b)
    def test_package_mismatch(self):
        b=fixture(); b['components']['frida']['package']='other.app'
        with self.assertRaises(ValueError): assess_bundle(b)
    def test_duplicate_id(self):
        b=fixture(); b['components']['http']['observations'].append(copy.deepcopy(b['components']['http']['observations'][0]))
        with self.assertRaises(ValueError): assess_bundle(b)
    def test_unverified_claims(self):
        b=fixture(); b['isolation_verified']=True; b['session_linkage']='verified'; a=assess_bundle(b)
        self.assertFalse(a['isolation_verified']); self.assertEqual(a['session_linkage'],'unverified'); self.assertIsNone(a['risk_score']); self.assertEqual(a['malicious_behavior'],'not_established'); self.assertEqual(a['c2'],'not_assessed')
    def test_no_api_invocation_inference(self):
        a=assess_bundle(fixture()); self.assertFalse(any(f['category']=='instrumentation' for f in a['findings'])); self.assertEqual(a['coverage']['frida']['state'],'parsed_with_warnings')
    def test_no_observations(self):
        b=fixture()
        for role in ('http','logcat','frida'): b['components'][role]=None; b['sources'][role]=None
        a=assess_bundle(b); self.assertEqual(a['assessment_status'],'insufficient_observations'); self.assertEqual(a['findings'],[])
    def test_bad_response(self):
        b=fixture(); b['components']['http']['observations'][0]['status_code']=None
        with self.assertRaises(ValueError): assess_bundle(b)
    @unittest.skipUnless(os.environ.get('SPECTRE_RUNTIME_BASELINE'),'Set SPECTRE_RUNTIME_BASELINE to combined JSON')
    def test_actual_baseline(self):
        a=assess_file(Path(os.environ['SPECTRE_RUNTIME_BASELINE'])); s=a['summary']
        for k,v in {'http_requests':69,'http_responses':69,'http_hosts':4,'package_header_matches':15,'process_starts':5,'activity_displays':4,'native_crashes':1,'java_crashes':0,'anrs':0,'frida_records':593,'finding_count':7}.items(): self.assertEqual(s[k],v,k)
        self.assertEqual(s['structured_api_status'],'empty'); self.assertEqual(a['assessment_status'],'partial_evidence')
        self.assertEqual(len(a['bundle_sha256']),64)


if __name__=='__main__': unittest.main(verbosity=2)
