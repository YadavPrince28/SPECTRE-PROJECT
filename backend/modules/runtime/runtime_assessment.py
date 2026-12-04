"""Offline assessment of SPECTRE runtime bundles; no execution or network access."""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

ROLES = {'http': ('spectre.http.v1', 'observations', 'target_package'),
         'logcat': ('spectre.lifecycle.v1', 'events', 'package'),
         'frida': ('spectre.frida.v1', 'records', 'package')}
LIFECYCLE = {'PROCESS_START', 'ACTIVITY_DISPLAYED', 'FORCE_STOP', 'PROCESS_KILL',
             'PROCESS_DIED', 'NATIVE_CRASH', 'JAVA_CRASH', 'ANR'}
FRIDA = {'SCRIPT_LOAD_MESSAGE', 'INSTRUMENTATION_DIAGNOSTIC', 'QUALIFIED_IDENTIFIER',
         'AMBIGUOUS_IDENTIFIER', 'UNCLASSIFIED', 'BLANK'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def valid_digest(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None


def assess_bundle(bundle):
    """Validate internal consistency and derive findings from observations, not summary counts.

    References are to imported evidence, not independently authenticated raw files.
    An offline bundle cannot establish live execution, isolation, or session freshness.
    """
    require(isinstance(bundle, dict) and bundle.get('schema_version') == 'spectre.runtime.bundle.v1'
            and bundle.get('mode') == 'offline_import', 'Unsupported bundle schema or mode')
    report = bundle.get('report')
    require(isinstance(report, dict) and report.get('report_identity') == 'matched', 'Unmatched report identity')
    package = report.get('package')
    scan_hash = report.get('hash')
    require(isinstance(package, str) and re.fullmatch(r'[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+', package), 'Invalid package')
    require(isinstance(scan_hash, str) and re.fullmatch(r'[0-9a-f]{32}', scan_hash), 'Invalid APK MD5')
    sources, components = bundle.get('sources'), bundle.get('components')
    require(isinstance(sources, dict) and isinstance(components, dict), 'Missing source or component map')
    require(isinstance(sources.get('report'), dict) and valid_digest(sources['report'].get('sha256')), 'Invalid report source digest')
    seen = set()
    records, coverage = {}, {}
    for role, (schema, key, package_key) in ROLES.items():
        require(role in sources and role in components, f'Missing {role} map entry')
        component, source = components[role], sources[role]
        if component is None:
            require(source is None, f'{role}: source without component')
            records[role] = None
            coverage[role] = {'state': 'not_supplied', 'record_count': None, 'warning_count': None}
            continue
        require(isinstance(component, dict) and isinstance(source, dict), f'{role}: invalid component or source')
        require(component.get('schema_version') == schema and component.get(package_key) == package, f'{role}: schema or package mismatch')
        digest = source.get('sha256')
        embedded = component.get('source', {}).get('sha256') if role == 'http' and isinstance(component.get('source'), dict) else component.get('source_sha256')
        require(valid_digest(digest) and digest == embedded, f'{role}: source digest mismatch')
        items = component.get(key)
        require(isinstance(items, list), f'{role}: missing observation list')
        warnings = component.get('warnings')
        require(isinstance(warnings, list), f'{role}: invalid warnings')
        for item in items:
            require(isinstance(item, dict), f'{role}: invalid record')
            eid = item.get('evidence_id')
            require(isinstance(eid, str) and bool(eid) and eid not in seen, f'{role}: invalid or duplicate evidence ID')
            seen.add(eid)
            require(item.get('source_sha256') == digest, f'{role}: observation digest mismatch')
            line = item.get('request_line' if role == 'http' else 'source_line')
            require(type(line) is int and line > 0, f'{role}: invalid source line')
            if role == 'logcat':
                require(item.get('package') == package and item.get('event_type') in LIFECYCLE, 'logcat: invalid event or package')
            elif role == 'frida':
                require(item.get('package_context') == package and item.get('record_type') in FRIDA, 'frida: invalid record or package context')
            else:
                require(isinstance(item.get('method'), str) and bool(item['method']), 'http: missing method')
                require(item.get('host') is None or isinstance(item['host'], str), 'http: invalid host')
                status = item.get('status_code')
                require(status is None or (type(status) is int and 100 <= status <= 599), 'http: invalid status')
                if item.get('response_state') == 'recorded':
                    require(status is not None and type(item.get('response_line')) is int and item['response_line'] > line, 'http: invalid recorded response')
        records[role] = items
        coverage[role] = {'state': 'parsed_with_warnings' if warnings else ('parsed' if items else 'parsed_empty'),
                          'record_count': len(items), 'warning_count': len(warnings)}
    findings = []
    def add(code, category, title, role, items, interpretation):
        if not items:
            return
        findings.append({'finding_id': code, 'category': category, 'title': title,
                         'observation_count': len(items), 'interpretation': interpretation,
                         'evidence_refs': [{'evidence_id': x['evidence_id'], 'source_role': role,
                                            'source_sha256': x['source_sha256'],
                                            'source_line': x['request_line' if role == 'http' else 'source_line']}
                                           for x in items]})
    log = records['logcat']
    counts = Counter(x['event_type'] for x in (log or []))
    for event, code, title, category, explanation in [
        ('PROCESS_START','EXECUTION_PROCESS','Target process starts observed','execution','Process creation does not prove a fully operational application.'),
        ('ACTIVITY_DISPLAYED','EXECUTION_UI','Activity display records observed','execution','Android reported activity display; user interaction is not independently established.'),
        ('NATIVE_CRASH','STABILITY_NATIVE','Native crash records observed','stability','Cause unknown; not evidence of sandbox evasion.'),
        ('JAVA_CRASH','STABILITY_JAVA','Java fatal exception records observed','stability','Cause and intent are not established.'),
        ('ANR','STABILITY_ANR','ANR records observed','stability','Unresponsiveness is not evidence of maliciousness.')]:
        add(code, category, title, 'logcat', [x for x in (log or []) if x['event_type']==event], explanation)
    http = records['http']
    responses = [x for x in (http or []) if x.get('response_state') == 'recorded']
    header_matches = [x for x in (http or []) if x.get('attribution') == 'package_header_match_unverified']
    hosts = sorted({x['host'] for x in (http or []) if x.get('host')})
    add('NETWORK_HTTP','network','Proxy-captured HTTP requests','http',http,'Capture-level observations; not all requests are attributable to the target application.')
    add('NETWORK_HEADER_MATCH','network','Target package header matches','http',header_matches,'Header matches support attribution but do not prove process ownership.')
    frida = records['frida']
    scripts = [x for x in (frida or []) if x['record_type']=='SCRIPT_LOAD_MESSAGE']
    diagnostics = [x for x in (frida or []) if x['record_type']=='INSTRUMENTATION_DIAGNOSTIC']
    add('INSTRUMENTATION_LOAD','instrumentation','Script-load messages recorded','frida',scripts,'A script-load message is not proof of a successful hook or app behavior.')
    add('INSTRUMENTATION_DIAGNOSTICS','instrumentation','Instrumentation diagnostic messages recorded','frida',diagnostics,'Tool-reported diagnostics, not target application operations.')
    api = components['frida'].get('structured_api_status','unknown') if frida is not None else 'not_evaluated'
    gaps = ['Session linkage and report freshness are unverified.', 'Sandbox isolation is unverified.',
            'Raw file digests were not independently recomputed by this assessment.',
            'No process-level HTTP attribution or complete cross-source timeline.']
    for role in ROLES:
        if records[role] is None: gaps.append(f'{role} evidence not supplied.')
        elif coverage[role]['warning_count']: gaps.append(f'{role} parser reported warnings; consult the source bundle.')
    gaps.append('Structured API invocation coverage is unverified; no invocation findings generated.')
    summary = {'http_requests': None if http is None else len(http),
               'http_responses': None if http is None else len(responses),
               'http_hosts': None if http is None else len(hosts),
               'package_header_matches': None if http is None else len(header_matches),
               'process_starts': None if log is None else counts['PROCESS_START'],
               'activity_displays': None if log is None else counts['ACTIVITY_DISPLAYED'],
               'native_crashes': None if log is None else counts['NATIVE_CRASH'],
               'java_crashes': None if log is None else counts['JAVA_CRASH'],
               'anrs': None if log is None else counts['ANR'],
               'frida_records': None if frida is None else sum(x['record_type']!='BLANK' for x in frida),
               'structured_api_status': api,
               'execution_in_supplied_log': 'observed' if counts['PROCESS_START'] or counts['ACTIVITY_DISPLAYED'] else 'unverified',
               'finding_count': len(findings)}
    return {'schema_version':'spectre.runtime.assessment.v1','mode':'offline_import','package':package,'apk_md5':scan_hash,
            'assessment_status':'partial_evidence' if findings else 'insufficient_observations',
            'malicious_behavior':'not_established','c2':'not_assessed','risk_score':None,
            'session_linkage':'unverified','report_freshness':'unverified','isolation_verified':False,
            'summary':summary,'coverage':coverage,'observed_http_hosts':hosts,'findings':findings,'limitations':gaps}


def assess_file(path):
    data = Path(path).read_bytes()
    result = assess_bundle(json.loads(data))
    result['bundle_sha256'] = hashlib.sha256(data).hexdigest()
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    args = p.parse_args()
    if args.output.exists() or args.input.resolve() == args.output.resolve():
        p.error('Output must be new and distinct from input')
    try:
        result = assess_file(args.input)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open('x', encoding='utf-8') as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
            f.write('\n')
        print(json.dumps({k:result[k] for k in ('assessment_status','summary','coverage','malicious_behavior','c2','risk_score')}, indent=2))
    except (ValueError, OSError) as exc:
        p.exit(1, 'Assessment failed: '+ (str(exc) if isinstance(exc, ValueError) else type(exc).__name__)+'\n')


if __name__ == '__main__':
    main()
