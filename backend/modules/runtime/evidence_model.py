"""Minimal evidence model for offline MobSF HTTP capture parsing."""
from dataclasses import dataclass, asdict
from typing import Optional

SCHEMA_VERSION = "spectre.http.v1"

@dataclass(frozen=True)
class HTTPObservation:
    evidence_id: str
    source_sha256: str
    request_line: int
    response_line: Optional[int]
    method: str
    scheme: str
    host: str
    port: Optional[int]
    http_version: str
    status_code: Optional[int]
    response_http_version: Optional[str]
    response_state: str
    attribution: str
    # A matching request header is an attribution hint, not a verified UID.
    # No URL path, query, body, cookie or header value is exported.
    def to_dict(self):
        return asdict(self)
