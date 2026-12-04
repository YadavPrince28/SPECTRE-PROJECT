"""SPECTRE v4.4a: local report retrieval and offline response validation.
No APK upload, launch, instrumentation, or device commands are dispatched.
"""
from __future__ import annotations
import argparse
import getpass
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

import requests
try:
    from dotenv import load_dotenv

    current_dir = Path(__file__).resolve().parent
    env_paths = [
        current_dir.parent / ".env",          # backend/.env
        current_dir.parent.parent / ".env",   # root/.env
        current_dir / ".env",
    ]
    for p in env_paths:
        if p.is_file():
            load_dotenv(dotenv_path=p, override=True)
            break
except ImportError:
    pass

class MobSFError(RuntimeError):
    """Sanitized API or contract error; never includes raw response or credentials."""


REPORT_ROUTE = '/api/v1/dynamic/report_json'


def validate_hash(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r'[0-9a-fA-F]{32}', value):
        raise ValueError('Expected a 32-character MobSF MD5 identifier')
    return value.lower()


def validate_response(operation: str, http_status: int, body: object) -> dict:
    """Check the wrapper contract, not actual Android execution."""
    if operation not in {'start', 'activity', 'stop', 'report'}:
        raise ValueError('Unsupported operation')
    if http_status != 200:
        raise MobSFError(f'{operation}: HTTP {http_status}')
    if not isinstance(body, dict) or not body:
        raise MobSFError(f'{operation}: expected a nonempty JSON object')
    if 'error' in body:
        raise MobSFError(f'{operation}: API returned an error field')
    if operation in {'activity', 'stop'} and body.get('status') != 'ok':
        raise MobSFError(f'{operation}: API did not report status=ok')
    if operation in {'start', 'report'} and 'status' in body and body['status'] != 'ok':
        raise MobSFError(f'{operation}: unexpected explicit status')
    return body


def validate_report_identity(body: dict, scan_hash: str, package: str) -> dict:
    expected = validate_hash(scan_hash)
    if not isinstance(package, str) or not package.strip():
        raise ValueError('Expected target package name')
    validate_response('report', 200, body)
    actual = body.get('hash')
    if not isinstance(actual, str) or actual.lower() != expected:
        raise MobSFError('report: missing or mismatched APK hash')
    if body.get('package') != package:
        raise MobSFError('report: missing or mismatched package')
    return body


class MobSFReportClient:
    """Read-only client for the local MobSF instance, deliberately not a controller."""
    def __init__(self, base_url: str, api_key: str, transport=None):
        parsed = urlsplit(base_url)
        if (parsed.scheme not in {'http', 'https'} or
            parsed.hostname not in {'localhost', '127.0.0.1', '::1'} or
            parsed.username is not None or parsed.password is not None or
            parsed.path not in {'', '/'} or parsed.query or parsed.fragment):
            raise ValueError('Use a loopback MobSF base URL only')
        if not api_key or not api_key.strip():
            raise ValueError('Missing MobSF API key')
        self.base_url = base_url.rstrip('/')
        self._headers = {'Authorization': api_key.strip()}
        self._owns_transport = transport is None
        self._transport = transport if transport is not None else requests.Session()
        if self._owns_transport:
            self._transport.trust_env = False

    def close(self):
        if self._owns_transport:
            self._transport.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def fetch_dynamic_report(self, scan_hash: str, package: str) -> dict:
        scan_hash = validate_hash(scan_hash)
        if not isinstance(package, str) or not package.strip():
            raise ValueError('Expected target package name')
        try:
            response = self._transport.post(
                self.base_url + REPORT_ROUTE, headers=self._headers,
                data={'hash': scan_hash}, timeout=(5, 45), allow_redirects=False)
        except requests.exceptions.RequestException:
            raise MobSFError('report: transport failure or timeout') from None
        if response.status_code != 200:
            raise MobSFError(f'report: HTTP {response.status_code}')
        try:
            body = response.json()
        except ValueError:
            raise MobSFError('report: invalid JSON') from None
        validate_response('report', response.status_code, body)
        return validate_report_identity(body, scan_hash, package)


def summary(report: dict) -> dict:
    """Metadata only: don't print raw URLs, cookies or report contents."""
    return {'report_identity': 'matched', 'hash': report['hash'],
            'package': report['package'], 'mobsf_version': report.get('version'),
            'freshness': 'unverified', 'execution_verified': False,
            'api_monitor_export': ('nonempty' if report.get('apimon') or report.get('droidmon') else 'empty_or_missing')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--input', type=Path, help='Validate a saved dynamic JSON report offline')
    group.add_argument('--fetch-existing', action='store_true', help='Retrieve existing local report; never start analysis')
    parser.add_argument('--hash', required=True)
    parser.add_argument('--package', required=True)
    parser.add_argument('--url', default='http://127.0.0.1:8080')
    args = parser.parse_args()
    try:
        if args.input:
            report = json.loads(args.input.read_text(encoding='utf-8-sig'))
            validate_report_identity(report, args.hash, args.package)
        else:
            key = os.environ.get('MOBSF_API_KEY') or getpass.getpass('Local MobSF API key: ')
            with MobSFReportClient(args.url, key) as client:
                report = client.fetch_dynamic_report(args.hash, args.package)
        print(json.dumps(summary(report), indent=2))
    except (MobSFError, ValueError, OSError) as exc:
        # Avoid raw file contents or exception text from JSON decoding.
        parser.exit(1, f'Validation failed: {exc if isinstance(exc, MobSFError) else type(exc).__name__}\n')


if __name__ == '__main__':
    main()
