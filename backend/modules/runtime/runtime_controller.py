"""Offline runtime controller: validate an existing report and combine saved evidence.
No APK execution, network requests, instrumentation, or device commands.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re

from .http_traffic_parser import parse_capture
from .logcat_parser import parse_logcat
from .frida_parser import parse_frida
from .mobsf_client import MobSFError, validate_report_identity, validate_hash, summary as report_summary

SCHEMA = 'spectre.runtime.bundle.v1'


def _digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def build_runtime_bundle(*, report_path, scan_hash, package, http_path=None,
                         logcat_path=None, frida_path=None):
    """Read-only, explicit inputs. Identity validation precedes all parsing.

    Matching report identity is NOT evidence that raw logs are from the same run.
    Missing inputs are represented as null, never as zero observations.
    Parser errors propagate: an invalid input is not silently treated as absent.
    """
    scan_hash = validate_hash(scan_hash)
    if not isinstance(package, str) or not re.fullmatch(r'[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+', package):
        raise ValueError('Expected Android package name')
    paths = {'report': Path(report_path), 'http': Path(http_path) if http_path is not None else None,
             'logcat': Path(logcat_path) if logcat_path is not None else None,
             'frida': Path(frida_path) if frida_path is not None else None}
    supplied = [p.resolve() for p in paths.values() if p is not None]
    if len(set(supplied)) != len(supplied):
        raise ValueError('Each evidence role requires a distinct input file')
    data = paths['report'].read_bytes()
    report_hash = hashlib.sha256(data).hexdigest()
    report = validate_report_identity(json.loads(data), scan_hash, package)
    sources = {'report': {'filename': paths['report'].name, 'sha256': report_hash}}
    components = {'http': None, 'logcat': None, 'frida': None}
    for role, parser in (('http', parse_capture), ('logcat', parse_logcat), ('frida', parse_frida)):
        p = paths[role]
        if p is None:
            sources[role] = None
            continue
        if role == 'frida':
            result = parser(p, package, dynamic_report=paths['report'])
            if result['dynamic_report']['source_sha256'] != report_hash:
                raise ValueError('Report changed during parsing')
        else:
            result = parser(p, package)
        digest = result['source']['sha256'] if role == 'http' else result['source_sha256']
        if digest != _digest(p):
            raise ValueError(f'{role} source changed during parsing')
        sources[role] = {'filename': p.name, 'sha256': digest}
        components[role] = result
    if _digest(paths['report']) != report_hash:
        raise ValueError('Report changed during parsing')
    http, logcat, frida = (components[k] for k in ('http', 'logcat', 'frida'))
    hs = http['summary'] if http is not None else None
    ls = logcat['summary'] if logcat is not None else None
    fs = frida['summary'] if frida is not None else None
    # Counts only; don't add incompatible event categories or infer maliciousness.
    summary = {
        'http_requests': hs['parsed_requests'] if hs is not None else None,
        'http_responses': hs['recorded_responses'] if hs is not None else None,
        'http_hosts': hs['unique_hosts'] if hs is not None else None,
        'process_starts': ls['PROCESS_START'] if ls is not None else None,
        'activity_displays': ls['ACTIVITY_DISPLAYED'] if ls is not None else None,
        'native_crashes': ls['NATIVE_CRASH'] if ls is not None else None,
        'java_crashes': ls['JAVA_CRASH'] if ls is not None else None,
        'anrs': ls['ANR'] if ls is not None else None,
        'frida_records': sum(fs.values()) - fs['BLANK'] if fs is not None else None,
        'structured_api_status': frida['structured_api_status'] if frida is not None else 'not_evaluated',
        'parsed_api_invocations': frida['parsed_api_invocations'] if frida is not None else None,
        'execution_in_supplied_log': logcat['execution_status'] if logcat is not None else 'unverified',
    }
    return {'schema_version': SCHEMA, 'mode': 'offline_import', 'report': report_summary(report),
            'session_linkage': 'unverified', 'report_freshness': 'unverified',
            'isolation_verified': False, 'live_session_execution_verified': False,
            'sources': sources, 'summary': summary,
            'coverage': {k: 'parsed_input' if v is not None else 'not_supplied' for k,v in components.items()},
            'limitations': ['Matching report identity does not link raw logs to a particular execution.',
                            'Imported logs are not proof of current device state or sandbox isolation.',
                            'No cross-source chronological merge, C2 classification or malware verdict.',
                            'Parser-specific warnings and limitations remain in components.'],
            'components': components}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for flag in ('report', 'output'):
        p.add_argument('--'+flag, required=True, type=Path)
    for flag in ('http', 'logcat', 'frida'):
        p.add_argument('--'+flag, type=Path)
    p.add_argument('--hash', required=True)
    p.add_argument('--package', required=True)
    args = p.parse_args()
    if args.output.exists() or any(args.output.resolve() == f.resolve() for f in (args.report,args.http,args.logcat,args.frida) if f is not None):
        p.error('Output must be new and distinct from all input files')
    try:
        result = build_runtime_bundle(report_path=args.report, scan_hash=args.hash, package=args.package,
                                      http_path=args.http, logcat_path=args.logcat, frida_path=args.frida)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open('x', encoding='utf-8') as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
            f.write('\n')
        print(json.dumps({'summary': result['summary'], 'coverage': result['coverage'],
                          'session_linkage': result['session_linkage']}, indent=2))
    except (MobSFError, ValueError, OSError) as e:
        p.exit(1, f'Import failed: {str(e) if isinstance(e, MobSFError) else type(e).__name__}\n')


if __name__ == '__main__':
    main()
