"""Offline parser for MobSF Frida text and optional dynamic JSON summary.
No instrumentation, network, or device operations are performed.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

SCHEMA_VERSION = 'spectre.frida.v1'
QUALIFIED = re.compile(r'[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+')
SIMPLE = re.compile(r'[A-Za-z_$][A-Za-z0-9_$]*')
SCRIPT = re.compile(r'Loaded Frida Script - ([A-Za-z0-9_.-]+)')
DIAGNOSTIC = re.compile(r'\[([^\]\r\n]+)\]\s*(.*)')
PACKAGE = re.compile(r'[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+')
KINDS = ('SCRIPT_LOAD_MESSAGE', 'INSTRUMENTATION_DIAGNOSTIC', 'QUALIFIED_IDENTIFIER', 'AMBIGUOUS_IDENTIFIER', 'UNCLASSIFIED', 'BLANK')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def parse_frida(path, package, dynamic_report=None):
    """Parse source records without inferring API calls or malware behaviour."""
    if not PACKAGE.fullmatch(package):
        raise ValueError('Expected an Android package name')
    data = Path(path).read_bytes()
    digest = sha(data)
    lines = data.decode('utf-8-sig', errors='replace').splitlines()
    records = []
    counts = Counter()
    diagnostic_counts = Counter()
    identifiers = set()
    scripts = set()
    warnings = []
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        details = {}
        m = SCRIPT.fullmatch(line)
        d = DIAGNOSTIC.fullmatch(line)
        if not line:
            kind = 'BLANK'
        elif m:
            kind = 'SCRIPT_LOAD_MESSAGE'
            details = {'script_name': m[1], 'meaning': 'load_message_only'}
            scripts.add(m[1])
        elif d:
            kind = 'INSTRUMENTATION_DIAGNOSTIC'
            msg = d[2].lower()
            # Textual status only; not verification of instrumentation success.
            if 'not found' in msg or 'not available' in msg:
                status = 'reported_unavailable'
            elif 'bypassed' in msg:
                status = 'reported_action'
            else:
                status = 'other_message'
            diagnostic_counts[status] += 1
            details = {'reported_status': status}
        elif QUALIFIED.fullmatch(line):
            kind = 'QUALIFIED_IDENTIFIER'
            identifiers.add(line)
            details = {'identifier': line,
                       'target_namespace_match': line.startswith(package + '.'),
                       'meaning': 'class_like_name_only'}
        elif SIMPLE.fullmatch(line):
            kind = 'AMBIGUOUS_IDENTIFIER'
            details = {'identifier': line, 'meaning': 'unqualified_name_only'}
        else:
            kind = 'UNCLASSIFIED'
        counts[kind] += 1
        if kind != 'BLANK':
            records.append({'evidence_id': sha(f'{digest}:{number}:{kind}:{package}'.encode()),
                            'source_sha256': digest, 'source_line': number,
                            'record_type': kind, 'package_context': package,
                            'timestamp_raw': None, 'details': details})
    if not lines:
        warnings.append('Empty Frida log; instrumentation coverage is unknown.')
    if counts['UNCLASSIFIED']:
        warnings.append('Some text records were not recognised; refer to original source lines.')
    report = None
    api_status = 'not_supplied'
    if dynamic_report is not None:
        report_data = Path(dynamic_report).read_bytes()
        doc = json.loads(report_data)
        if not isinstance(doc, dict) or doc.get('package') != package:
            raise ValueError('Dynamic report package missing or does not match target package')
        fields = {}
        for key in ('apimon', 'droidmon'):
            val = doc.get(key)
            if key not in doc or val is None:
                state = 'missing'
            elif isinstance(val, (dict, list)):
                state = 'present_unparsed' if val else 'empty'
            else:
                state = 'unsupported_type'
            fields[key] = {'state': state, 'container_entries': len(val) if isinstance(val, (dict, list)) else None}
        states = {v['state'] for v in fields.values()}
        if 'present_unparsed' in states:
            api_status = 'present_unparsed'
        elif states == {'empty'}:
            api_status = 'empty'
        elif 'unsupported_type' in states:
            api_status = 'unsupported_type'
        else:
            api_status = 'missing_or_empty'
        report = {'source_sha256': sha(report_data), 'reported_package': doc['package'],
                  'reported_sample_hash': doc.get('hash') if isinstance(doc.get('hash'), str) and re.fullmatch(r'[0-9a-fA-F]{32,64}', doc['hash']) else None,
                  'frida_logs_flag': doc.get('frida_logs') if isinstance(doc.get('frida_logs'), bool) else None,
                  'api_fields': fields,
                  'runtime_dependency_entries': len(doc['runtime_dependencies']) if isinstance(doc.get('runtime_dependencies'), list) else None}
    warnings.append('Structured API invocation coverage is unverified; text records are not API calls.')
    return {'schema_version': SCHEMA_VERSION, 'source_sha256': digest, 'package': package,
            'source_lines': len(lines), 'summary': {k: counts[k] for k in KINDS},
            'unique_qualified_identifiers': len(identifiers),
            'unique_script_names': len(scripts),
            'diagnostic_summary': dict(sorted(diagnostic_counts.items())),
            'dynamic_report': report, 'structured_api_status': api_status,
            'parsed_api_invocations': 0, 'api_coverage': 'unverified',
            'warnings': warnings,
            'limitations': ['Text classifier for the supplied MobSF format; unknown record formats are not interpreted.',
                            'Script-load messages and class-like names do not establish API calls, hook success or malicious behaviour.',
                            'No verified timestamps or process-level attribution in this source.',
                            'Package match does not independently prove that the two sources belong to the same run.',
                            'Nonempty API containers are inventoried, not interpreted until a validated event schema is available.',
                            'Raw diagnostic text is not exported; inspect original source lines if needed.'],
            'records': records}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input', required=True)
    p.add_argument('--output', required=True)
    p.add_argument('--package', required=True)
    p.add_argument('--dynamic-report')
    args = p.parse_args()
    output = Path(args.output)
    if any(output.resolve() == Path(x).resolve() for x in (args.input, args.dynamic_report) if x):
        p.error('Output must not overwrite original evidence')
    result = parse_frida(args.input, args.package, args.dynamic_report)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('x', encoding='utf-8') as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    print(json.dumps({k: result[k] for k in ('source_lines', 'summary', 'diagnostic_summary', 'structured_api_status', 'parsed_api_invocations', 'api_coverage')}, indent=2))

if __name__ == '__main__':
    main()
