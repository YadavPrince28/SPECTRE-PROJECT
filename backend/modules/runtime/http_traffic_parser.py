"""Offline parser for MobSF text web captures. No network or APK execution."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

from .evidence_model import HTTPObservation, SCHEMA_VERSION

SEPARATOR = re.compile(r"={5,}")
REQUEST = re.compile(r"([A-Z][A-Z0-9!#$%&'*+.^_`|~-]*)\s+(\S+)\s+(HTTP/\d+(?:\.\d+)?)")
RESPONSE = re.compile(r"(HTTP/\d+(?:\.\d+)?)\s+([1-5]\d{2})(?:\s+.*)?")
HEADER = re.compile(r"([^:\s]+):\s*(.*)")


def _markers(lines):
    """Recognize the three-line section delimiter, not URL-like text in bodies."""
    for i in range(1, len(lines) - 1):
        kind = lines[i].strip()
        if (kind in {"REQUEST", "RESPONSE"}
                and SEPARATOR.fullmatch(lines[i - 1].strip())
                and SEPARATOR.fullmatch(lines[i + 1].strip())):
            yield i, kind


def _headers(lines, start, end):
    headers = {}
    for line in lines[start:end]:
        if not line.strip():
            break
        match = HEADER.fullmatch(line)
        if not match:
            break
        name = match[1].lower()
        headers.setdefault(name, []).append(match[2].strip())
    return headers


def parse_capture(path, target_package=None):
    path = Path(path)
    data = path.read_bytes()
    source_sha256 = hashlib.sha256(data).hexdigest()
    lines = data.decode("utf-8-sig", errors="replace").splitlines()
    markers = list(_markers(lines))
    warnings = []
    records = []
    pending = None

    def finish(response=None, state="missing"):
        nonlocal pending
        if pending is None:
            return
        version, status, response_line = response or (None, None, None)
        records.append(HTTPObservation(
            evidence_id=f"HTTP-{source_sha256}-{pending['request_line']}",
            source_sha256=source_sha256,
            response_line=response_line, status_code=status,
            response_http_version=version, response_state=state, **pending))
        pending = None

    for n, (i, kind) in enumerate(markers):
        start = i + 2
        end = markers[n + 1][0] - 1 if n + 1 < len(markers) else len(lines)
        line = lines[start].strip() if start < end else ""
        if kind == "REQUEST":
            finish()
            match = REQUEST.fullmatch(line)
            if not match:
                warnings.append({"line": start + 1, "reason": "invalid_request_line"})
                continue
            method, target, version = match.groups()
            try:
                url = urlsplit(target)
                host = url.hostname
                port = url.port
                if (url.scheme.lower() not in {"http", "https"} or not host
                        or any(c.isspace() or c in "%/\\?#" for c in host)):
                    raise ValueError("unsupported target")
            except ValueError:
                warnings.append({"line": start + 1, "reason": "unsupported_request_target"})
                continue
            headers = _headers(lines, start + 1, end)
            values = headers.get("x-requested-with", [])
            if not target_package:
                attribution = "target_not_supplied"
            elif values == [target_package]:
                attribution = "package_header_match_unverified"
            elif values:
                attribution = "other_or_ambiguous_header"
            else:
                attribution = "unattributed"
            pending = dict(request_line=start + 1, method=method, scheme=url.scheme.lower(),
                           host=host.lower(), port=port, http_version=version,
                           attribution=attribution)
        else:
            if pending is None:
                warnings.append({"line": start + 1, "reason": "orphan_response"})
                continue
            match = RESPONSE.fullmatch(line)
            if match:
                version, code = match.groups()
                if int(code) < 200 and int(code) != 101:
                    # An informational response is not a final response.
                    warnings.append({"line": start + 1, "reason": "informational_response"})
                    continue
                finish((version, int(code), start + 1), "recorded")
            else:
                warnings.append({"line": start + 1, "reason": "invalid_response_line"})
                finish((None, None, start + 1), "invalid")
    finish()
    summary = {
        "request_markers": sum(k == "REQUEST" for _, k in markers),
        "response_markers": sum(k == "RESPONSE" for _, k in markers),
        "parsed_requests": len(records),
        "recorded_responses": sum(r.response_state == "recorded" for r in records),
        "unique_hosts": len({r.host for r in records}),
        "methods": dict(sorted(Counter(r.method for r in records).items())),
        "status_codes": dict(sorted(Counter(str(r.status_code) for r in records if r.status_code is not None).items())),
        "hosts": dict(sorted(Counter(r.host for r in records).items())),
        "attribution": dict(sorted(Counter(r.attribution for r in records).items())),
        "response_states": dict(sorted(Counter(r.response_state for r in records).items())),
        "warnings": len(warnings),
    }
    return {"schema_version": SCHEMA_VERSION,
            "source": {"filename": path.name, "sha256": source_sha256,
                       "bytes": len(data), "type": "mobsf_web_traffic_text"},
            "target_package": target_package,
            "summary": summary, "warnings": warnings,
            "observations": [r.to_dict() for r in records]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--package", default=None)
    args = parser.parse_args()
    if args.input.resolve() == args.output.resolve():
        parser.error("Input and output must be different files")
    if args.output.exists():
        parser.error("Output already exists; choose a new filename")
    report = parse_capture(args.input, args.package)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(json.dumps(report["summary"], indent=2))
    print(f"Saved: {args.output}")


if __name__ == "__main__":
    main()
