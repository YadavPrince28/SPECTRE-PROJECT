"""Offline Android threadtime Logcat lifecycle parser. No device or network access."""
import argparse
from collections import Counter
from dataclasses import dataclass, asdict
import hashlib
import json
from pathlib import Path
import re

SCHEMA_VERSION = 'spectre.lifecycle.v1'
LINE = re.compile(r'^(\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)\s+(\d+)\s+(\d+)\s+([VDIWEFS])\s+([^:]*):\s*(.*)$')

@dataclass(frozen=True)
class LifecycleObservation:
    evidence_id: str
    source_sha256: str
    event_type: str
    timestamp_raw: str
    package: str
    process_name: str | None
    target_pid: int | None
    reporter_pid: int
    source_line: int
    supporting_lines: list[int]
    details: dict


def parse_logcat(path, package):
    if not re.fullmatch(r'[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+', package):
        raise ValueError('Expected an Android package name')
    data = Path(path).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    events = []
    warnings = []
    records = []
    for n, line in enumerate(data.decode('utf-8', errors='replace').splitlines(), 1):
        m = LINE.match(line)
        if m:
            ts, pid, tid, level, tag, msg = m.groups()
            records.append((n, ts, int(pid), tag.strip(), msg))
    def matches(name):
        return name == package or name.startswith(package + ':')
    def emit(kind, rec, name=None, target=None, details=None, support=None):
        n, ts, pid, _, _ = rec
        eid = hashlib.sha256(f'{digest}:{n}:{kind}:{package}'.encode()).hexdigest()
        events.append(LifecycleObservation(eid, digest, kind, ts, package, name, target, pid, n, support or [], details or {}))
    # Track pending crash records only within a bounded line window. Do not
    # infer a target from a truncated process name or from unrelated logs.
    java_pending = {}
    native_pending = {}
    for rec in records:
        n, ts, pid, tag, msg = rec
        if tag == 'ActivityManager':
            m = re.match(r'Start proc (\d+):([^/\s]+)/', msg)
            if m and matches(m[2]):
                emit('PROCESS_START', rec, m[2], int(m[1])); continue
            m = re.match(r'Force stopping (\S+)', msg)
            if m and m[1] == package:
                emit('FORCE_STOP', rec); continue
            m = re.match(r'Killing (\d+):([^/\s]+)/', msg)
            if m and matches(m[2]):
                emit('PROCESS_KILL', rec, m[2], int(m[1])); continue
            m = re.match(r'Process (\S+) \(pid (\d+)\) has died\b', msg)
            if m and matches(m[1]):
                emit('PROCESS_DIED', rec, m[1], int(m[2])); continue
            m = re.match(r'ANR in ([^\s(]+)', msg)
            if m and matches(m[1]):
                emit('ANR', rec, m[1]); continue
        if tag in ('ActivityTaskManager', 'ActivityManager'):
            m = re.match(r'Displayed ([^/\s]+)/([^:\s]+):\s*(\+\S+)', msg)
            if m and m[1] == package:
                emit('ACTIVITY_DISPLAYED', rec, details={'activity': m[2], 'startup_duration_raw': m[3]}); continue
        if tag == 'AndroidRuntime':
            if msg.startswith('FATAL EXCEPTION:'):
                java_pending[pid] = rec
            else:
                m = re.match(r'Process: (\S+), PID: (\d+)\b', msg)
                if m:
                    prior = java_pending.pop(pid, None)
                    if prior and n-prior[0] <= 50 and int(m[2]) == pid and matches(m[1]):
                        emit('JAVA_CRASH', prior, m[1], int(m[2]), support=[n])
        if tag == 'DEBUG':
            if msg.startswith('*** ***'):
                native_pending.pop(pid, None)
            m = re.match(r'pid: (\d+), tid: \d+, name: .*? >>> (\S+) <<<', msg)
            if m:
                native_pending.pop(pid, None)
                if matches(m[2]):
                    native_pending[pid] = (rec, int(m[1]), m[2])
                continue
            m = re.match(r'signal (\d+) \(([^)]+)\)', msg)
            if m:
                prior = native_pending.pop(pid, None)
                if prior and n-prior[0][0] <= 50:
                    identity, target, name = prior
                    emit('NATIVE_CRASH', identity, name, target, {'signal_number':int(m[1]), 'signal':m[2]}, [n])
    events.sort(key=lambda e:e.source_line)
    counts = Counter(e.event_type for e in events)
    kinds = ['PROCESS_START','ACTIVITY_DISPLAYED','FORCE_STOP','PROCESS_KILL','PROCESS_DIED','NATIVE_CRASH','JAVA_CRASH','ANR']
    if not records:
        warnings.append('No supported threadtime records found.')
    if not events:
        warnings.append('No supported target lifecycle observations found; execution remains unverified.')
    if native_pending:
        warnings.append('At least one target tombstone identity lacked a matching signal record.')
    summary = {k:counts[k] for k in kinds}
    return {'schema_version':SCHEMA_VERSION,'source_sha256':digest,'package':package,
            'source_lines':len(data.decode('utf-8',errors='replace').splitlines()),'threadtime_records':len(records),
            'summary':summary,'execution_status':'observed' if counts['PROCESS_START'] or counts['ACTIVITY_DISPLAYED'] else 'unverified',
            'warnings':warnings,'limitations':['Whole capture, not a verified analysis-session time window.', 'Raw timestamps lack year and timezone; source order is retained.', 'Only supported explicit log patterns counted; zero is not proof of absence.', 'Native crashes require package identity and signal in a debugger tombstone; Java crashes require paired fatal and process records.', 'No crash cause, malware verdict, or sandbox-evasion inference.'],
            'events':[e.to_dict() if hasattr(e,'to_dict') else asdict(e) for e in events]}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--input',required=True); ap.add_argument('--output',required=True); ap.add_argument('--package',required=True)
    args=ap.parse_args()
    if Path(args.input).resolve() == Path(args.output).resolve():
        ap.error('Output must not overwrite original evidence')
    result=parse_logcat(args.input,args.package)
    output=Path(args.output); output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('x',encoding='utf-8') as f:
        json.dump(result,f,indent=2,ensure_ascii=False)
    print(json.dumps({'summary':result['summary'],'execution_status':result['execution_status'],'warnings':result['warnings']},indent=2))

if __name__=='__main__':
    main()
