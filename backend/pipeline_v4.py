"""SPECTRE v4 offline pipeline. No live analysis, legacy classifier or AI calls."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Callable

if __package__:
    from .modules.dynamic_analysis_v4 import analyze_dynamic
else:
    from modules.dynamic_analysis_v4 import analyze_dynamic


COMPONENT_KEYS = (
    'permission_risk', 'behavioral_family', 'dynamic_runtime',
    'social_engineering', 'genai_severity', 'malicious_api_chain',
    'network_exfiltration',
)


def calculate_final_score(results: dict[str, Any]) -> dict[str, Any]:
    """Fail closed: no compatible, validated scoring model in this phase.

    Deliberately does not consume even a supplied numeric legacy score.
    This gate is not a classifier and does not calculate a probability.
    """
    return {
        'score': None,
        'verdict': 'NOT_ASSESSED',
        'triage_tier': 'UNASSESSED',
        'malicious_probability': None,
        'threshold_used': None,
        'score_status': 'not_assessed',
        'component_scores': dict.fromkeys(COMPONENT_KEYS),
        'reason': 'No validated v4 risk model is connected; legacy scoring disabled.',
    }


def run_pipeline(
    apk_path: str | Path | None = None,
    job_id: str = 'spectre_v4_offline',
    telemetry_callback: Callable[..., None] | None = None,
    *,
    runtime_bundle: str | Path | None = None,
    static_report: str | Path | None = None,
) -> dict[str, Any]:
    """Explicit offline entry point; old APK-only callers fail before doing work."""
    if runtime_bundle is None or static_report is None:
        raise ValueError('Offline v4 requires runtime_bundle and static_report; APK-only live analysis is disabled in this entry point.')
    # Do not forward a live telemetry callback to an imported evidence workflow.
    dynamic = analyze_dynamic(
        apk_path=apk_path, job_id=job_id,
        runtime_bundle=runtime_bundle, static_report=static_report,
    )
    if (dynamic.get('schema_version') != 'spectre.m3.staged.v1'
            or dynamic.get('mode') != 'offline_import'
            or dynamic.get('identity', {}).get('report_identity') != 'matched'
            or dynamic.get('status') != 'partial'
            or dynamic.get('dynamic_risk_score') is not None
            or dynamic.get('legacy_scoring_compatible') is not False):
        raise ValueError('Unexpected M3 contract; refusing incompatible pipeline result.')
    static = {
        'status': 'imported_identity_only',
        'package_name': dynamic['package_name'],
        'md5': dynamic['mobsf_scan_hash'],
        'reported_apk_sha256': dynamic['identity']['reported_apk_sha256'],
        'apk_file_hashes': dynamic['identity']['apk_file_hashes'],
        'source_sha256': dynamic['identity']['static_report_sha256'],
        'permission_score': None,
        'permission_risk': None,
        'authenticity_status': 'not_assessed',
    }
    result = {
        'schema_version': 'spectre.pipeline.offline.v1',
        'job_id': job_id,
        'apk_path': str(apk_path) if apk_path is not None else None,
        'package_name': dynamic['package_name'],
        'mode': 'offline_import',
        'status': 'partial',
        'processing_status': 'complete',
        'static': static,
        'behavioral': {'status': 'not_run', 'behavioral_score': None},
        'dynamic': dynamic,
        'social': {'status': 'not_run', 'social_engineering_score': None},
        'genai': {'status': 'not_run', 'genai_score': None,
                  'reason': 'GenAI synthesis disabled until evidence-aware reporting is integrated.'},
        'module_status': {'M1': 'imported_identity_only', 'M2': 'not_run',
                          'M3': 'partial_evidence', 'M4': 'not_run', 'M5': 'not_run'},
        'legacy_scoring_compatible': False,
        'limitations': list(dynamic['limitations']) + [
            'Only M3 imported evidence is assessed; SPECTRE M1, M2, M4 and M5 did not run.',
            'No official-bank authenticity decision is based on package naming.',
            'No live sandbox, model inference or AI generation was performed.',
            'Offline entry point only; the existing web upload API and legacy frontend are not compatible.',
        ],
    }
    result['final_score'] = calculate_final_score(result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', required=True, type=Path)
    parser.add_argument('--static-report', required=True, type=Path)
    parser.add_argument('--apk', type=Path)
    parser.add_argument('--job-id', default='spectre_v4_offline')
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    inputs = (args.bundle, args.static_report, args.apk)
    if args.output.exists() or any(args.output.resolve() == p.resolve() for p in inputs if p is not None):
        parser.error('Output must be new and distinct from input files')
    try:
        result = run_pipeline(args.apk, args.job_id, runtime_bundle=args.bundle, static_report=args.static_report)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open('x', encoding='utf-8') as f:
            json.dump(result, f, indent=2, ensure_ascii=False, allow_nan=False)
            f.write('\n')
    except (ValueError, OSError, KeyError, TypeError) as exc:
        parser.exit(1, 'Offline pipeline failed: ' + type(exc).__name__ + '\n')
    print(json.dumps({
        'status': result['status'], 'processing_status': result['processing_status'],
        'package_name': result['package_name'], 'module_status': result['module_status'],
        'runtime_summary': result['dynamic']['runtime_summary'],
        'final_score': result['final_score'],
    }, indent=2))


if __name__ == '__main__':
    main()
