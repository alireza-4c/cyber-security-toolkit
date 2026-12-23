#!/usr/bin/env python3
"""Offline triage of exported Windows Security authentication events."""
import argparse, csv, json, sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

REQUIRED = {'TimeCreated', 'EventID', 'TargetUserName', 'IpAddress'}

def parse_time(value):
    value = value.strip().replace('Z', '+00:00')
    try:
        return datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"invalid TimeCreated value: {value}") from exc

def analyze(path, threshold=5, window_minutes=10):
    if threshold < 1 or window_minutes < 1:
        raise ValueError('threshold and window_minutes must be positive')
    with open(path, newline='', encoding='utf-8-sig') as f:
        reader = csv.DictReader(f)
        missing = REQUIRED - set(reader.fieldnames or [])
        if missing:
            raise ValueError('missing CSV columns: ' + ', '.join(sorted(missing)))
        rows = []
        for line, row in enumerate(reader, 2):
            try:
                event_id = int(row['EventID'])
                when = parse_time(row['TimeCreated'])
            except (ValueError, TypeError) as exc:
                raise ValueError(f'line {line}: {exc}') from exc
            if event_id in {4624, 4625, 4740}:
                rows.append({'time': when, 'id': event_id, 'user': row['TargetUserName'].strip() or '(unknown)',
                    'ip': row['IpAddress'].strip() or '(not-recorded)'})
    failures, successes = Counter(), Counter()
    users_by_ip, lockouts, failure_times = defaultdict(set), Counter(), defaultdict(list)
    for r in rows:
        if r['id'] == 4625:
            failures[r['ip']] += 1; users_by_ip[r['ip']].add(r['user']); failure_times[r['ip']].append(r['time'])
        elif r['id'] == 4624:
            successes[r['ip']] += 1
        else:
            lockouts[r['user']] += 1
    findings = []
    for ip, count in sorted(failures.items(), key=lambda x: (-x[1], x[0])):
        times = sorted(failure_times[ip]); peak = left = 0
        for right, current in enumerate(times):
            while (current - times[left]).total_seconds() > window_minutes * 60: left += 1
            peak = max(peak, right - left + 1)
        if peak >= threshold:
            findings.append({'type':'failure_burst','source_ip':ip,'failures':count,'peak_in_window':peak,
                'window_minutes':window_minutes,'target_users':sorted(users_by_ip[ip]),
                'successes_from_same_ip':successes[ip],'severity':'high' if successes[ip] else 'medium'})
        elif successes[ip] and count:
            findings.append({'type':'failure_then_success_candidate','source_ip':ip,'failures':count,
                'successes_from_same_ip':successes[ip],'target_users':sorted(users_by_ip[ip]),'severity':'review'})
    for user, count in sorted(lockouts.items()):
        findings.append({'type':'account_lockout','target_user':user,'events':count,'severity':'review'})
    return {'summary':{'events_processed':len(rows),'failed_logons':sum(failures.values()),
        'successful_logons':sum(successes.values()),'lockouts':sum(lockouts.values()),'findings':len(findings)},
        'findings':findings,'note':'Heuristic triage only; correlate with host, account, logon type and surrounding events.'}

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('csv_file',type=Path)
    p.add_argument('--threshold',type=int,default=5); p.add_argument('--window-minutes',type=int,default=10)
    p.add_argument('--output',type=Path); a=p.parse_args()
    try: report=analyze(a.csv_file,a.threshold,a.window_minutes)
    except (OSError,ValueError) as exc: print(f'error: {exc}',file=sys.stderr); return 2
    rendered=json.dumps(report,indent=2,ensure_ascii=False)
    if a.output: a.output.write_text(rendered+'\n',encoding='utf-8')
    print(rendered); return 1 if report['findings'] else 0
if __name__=='__main__': raise SystemExit(main())
