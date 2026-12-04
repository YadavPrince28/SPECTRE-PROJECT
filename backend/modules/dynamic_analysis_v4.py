"""Staged replacement M3 entry point. Offline evidence only; never executes an APK."""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import time
from .runtime.runtime_assessment import assess_bundle


def read_identity(path):
    raw = Path(path).read_bytes()
    report = json.loads(raw)
    if not isinstance(report, dict):
        raise ValueError('Invalid static report object')
    md5, sha256, package = (report.get(k) for k in ('md5', 'sha256', 'package_name'))
    if not isinstance(md5, str) or not re.fullmatch('[0-9a-fA-F]{32}', md5):
        raise ValueError('Invalid static report MD5')
    if not isinstance(sha256, str) or not re.fullmatch('[0-9a-fA-F]{64}', sha256):
        raise ValueError('Invalid static report SHA-256')
    if not isinstance(package, str) or not re.fullmatch(r'[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+', package):
        raise ValueError('Invalid static report package')
    return md5.lower(), sha256.lower(), package, hashlib.sha256(raw).hexdigest()


def hash_apk(path):
    md5, sha = hashlib.md5(usedforsecurity=False), hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            md5.update(block); sha.update(block)
    return md5.hexdigest(), sha.hexdigest()


def analyze_dynamic(apk_path=None, job_id='', static_result=None,
                    telemetry_callback=None, force_fresh=False, *,
                    runtime_bundle=None, static_report=None):
    """Staging interface; requires explicit imported evidence. No callback streaming.

    Do not wire into the legacy scoring pipeline: it coerces missing scores to zero.
    Matching reports and optional file hashes do not establish capture session linkage.
    """
    started = time.monotonic()
    if force_fresh:
        raise ValueError('Live execution is not supported by this staged module')
    if runtime_bundle is None or static_report is None:
        raise ValueError('Explicit runtime_bundle and static_report are required; no live fallback')
    paths = [Path(p).resolve() for p in (runtime_bundle, static_report, apk_path) if p is not None]
    if len(set(paths)) != len(paths):
        raise ValueError('Input roles must use distinct files')
    md5, sha, package, static_digest = read_identity(static_report)
    if static_result is not None:
        if not isinstance(static_result, dict) or static_result.get('package_name') != package:
            raise ValueError('Pipeline static package does not match imported report')
    data = Path(runtime_bundle).read_bytes()
    bundle = json.loads(data)
    assessment = assess_bundle(bundle)
    if assessment['apk_md5'] != md5 or assessment['package'] != package:
        raise ValueError('Static report and runtime bundle identity mismatch')
    actual_sha = None
    if apk_path is not None:
        actual_md5, actual_sha = hash_apk(apk_path)
        if (actual_md5, actual_sha) != (md5, sha):
            raise ValueError('APK file hashes do not match static report')
    assessment['bundle_sha256'] = hashlib.sha256(data).hexdigest()
    http = bundle['components']['http']
    # These are historical records, not live WebSocket messages. Never generate a timestamp.
    transactions = [] if http is None else [
        {k: r.get(k) for k in ('evidence_id', 'source_sha256', 'request_line',
                              'response_line', 'method', 'scheme', 'host', 'port',
                              'http_version', 'status_code', 'response_state', 'attribution')}
        for r in http['observations']]
    return {
        'schema_version': 'spectre.m3.staged.v1', 'module': 'dynamic_analysis',
        'mode': 'offline_import', 'status': 'partial', 'job_id': job_id,
        'package_name': package, 'apk_sha256': actual_sha, 'mobsf_scan_hash': md5,
        'identity': {'static_report_sha256': static_digest, 'reported_apk_sha256': sha,
                     'report_identity': 'matched',
                     'apk_file_hashes': 'matched' if actual_sha else 'not_checked'},
        'dynamic_risk_score': None, 'execution_confidence': None,
        'api_chain_score': None, 'verdict': 'NOT_ASSESSED',
        'score_status': 'not_assessed', 'legacy_scoring_compatible': False,
        'coverage': assessment['coverage'], 'runtime_summary': assessment['summary'],
        'runtime_assessment': assessment, 'findings': assessment['findings'],
        'historical_http_records': transactions if http is not None else None,
        'mitm_console': [], 'behavior_delta': [], 'network_delta': {},
        'api_chains': [], 'exfiltration_events': [],
        'legacy_fields_status': 'not_assessed_or_not_populated',
        'session_linkage': 'unverified', 'report_freshness': 'unverified',
        'isolation_verified': False, 'live_execution_verified': False,
        'errors': [], 'completed_at': datetime.now(timezone.utc).isoformat(),
        'duration_seconds': round(time.monotonic() - started, 3),
        'limitations': assessment['limitations'] + [
            'Staged interface only; do not pass to the legacy risk scorer or frontend.',
            'Empty legacy lists are placeholders, not absence of threats.',
            'No live telemetry or fresh execution; optional APK identity uses file hashes only.'
        ],
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bundle', required=True, type=Path)
    p.add_argument('--static-report', required=True, type=Path)
    p.add_argument('--apk', type=Path)
    p.add_argument('--output', required=True, type=Path)
    p.add_argument('--job-id', default='m46_offline')
    args = p.parse_args()
    if args.output.exists() or any(args.output.resolve() == x.resolve() for x in (args.bundle,args.static_report,args.apk) if x is not None):
        p.error('Output must be new and distinct from inputs')
    try:
        result = analyze_dynamic(args.apk, job_id=args.job_id, runtime_bundle=args.bundle, static_report=args.static_report)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open('x', encoding='utf-8') as f:
            json.dump(result, f, indent=2, ensure_ascii=False); f.write('\n')
        print(json.dumps({k:result[k] for k in ('status','package_name','identity','runtime_summary','dynamic_risk_score','verdict','legacy_scoring_compatible','session_linkage')}, indent=2))
    except (ValueError, OSError, KeyError, TypeError) as exc:
        p.exit(1, 'Import failed: ' + (str(exc) if isinstance(exc, ValueError) else type(exc).__name__) + '\n')


if __name__ == '__main__':
    main()
