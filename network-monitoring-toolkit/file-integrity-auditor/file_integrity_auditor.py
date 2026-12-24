#!/usr/bin/env python3
"""Offline SHA-256 file integrity baseline and verifier."""
import argparse, hashlib, json, os, sys
from pathlib import Path


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def scan(root):
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError('target must be a directory')
    records = {}
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(current) / d).is_symlink())
        for name in sorted(files):
            path = Path(current) / name
            if path.is_symlink() or not path.is_file():
                continue
            records[path.relative_to(root).as_posix()] = {
                'sha256': digest(path), 'size': path.stat().st_size
            }
    return records


def write_baseline(root, output):
    data = {'format': 1, 'algorithm': 'sha256', 'files': scan(root)}
    Path(output).write_text(json.dumps(data, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return len(data['files'])


def verify(root, baseline):
    data = json.loads(Path(baseline).read_text(encoding='utf-8'))
    if data.get('format') != 1 or data.get('algorithm') != 'sha256' or not isinstance(data.get('files'), dict):
        raise ValueError('unsupported or malformed baseline format')
    expected = data['files']
    for rel, item in expected.items():
        p = Path(rel)
        if p.is_absolute() or '..' in p.parts or not isinstance(item, dict) or not isinstance(item.get('sha256'), str):
            raise ValueError(f'invalid baseline entry: {rel!r}')
    actual = scan(root)
    added = sorted(actual.keys() - expected.keys())
    missing = sorted(expected.keys() - actual.keys())
    modified = sorted(k for k in actual.keys() & expected.keys() if actual[k]['sha256'] != expected[k]['sha256'])
    return {'added': added, 'missing': missing, 'modified': modified,
            'unchanged': len(actual.keys() & expected.keys()) - len(modified)}


def main(argv=None):
    parser = argparse.ArgumentParser(description='Offline SHA-256 file integrity auditor')
    sub = parser.add_subparsers(dest='command', required=True)
    b = sub.add_parser('baseline', help='create a baseline JSON')
    b.add_argument('directory'); b.add_argument('-o', '--output', default='integrity-baseline.json')
    v = sub.add_parser('verify', help='compare a directory with a baseline')
    v.add_argument('directory'); v.add_argument('baseline')
    args = parser.parse_args(argv)
    try:
        if args.command == 'baseline':
            count = write_baseline(args.directory, args.output)
            print(f'Baseline written: {args.output} ({count} regular files)')
            return 0
        result = verify(args.directory, args.baseline)
        print(json.dumps(result, indent=2))
        return 1 if result['added'] or result['missing'] or result['modified'] else 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f'error: {exc}', file=sys.stderr); return 2


if __name__ == '__main__':
    raise SystemExit(main())
