"""Inspect a stopped audit file and optionally export its verified prefix.

Never truncate, overwrite or replay the original. Prefix export requires an
explicit argument and does not claim to recover missing or damaged events.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from app.security.guard import AgentSecurityGuard

SIGNED_FIELDS = ('event_id', 'timestamp', 'phase', 'tool_name', 'action', 'severity',
                 'risk_score', 'categories', 'payload_sha256', 'previous_hash', 'run_id', 'metadata')


def _unique_fields(pairs):
    # A plain JSON load silently discards earlier decisions with the same key.
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError('Duplicate field in audit record')
    return fields


def file_sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(65536), b''):
            digest.update(chunk)
    return digest.hexdigest()


def inspect(path: Path, max_record_bytes=8 * 1024 * 1024, *, on_verified_record=None):
    """Visit verified records by 1-based ordinal. Discard results if the file changes."""
    before = path.stat()
    offset, records, head = 0, 0, '0' * 64
    reason = None
    decoder = json.JSONDecoder(object_pairs_hook=_unique_fields)
    with path.open('rb', buffering=65536) as handle:
        while True:
            line = handle.readline(max_record_bytes + 1)
            if not line:
                break
            if len(line) > max_record_bytes:
                reason = 'record_exceeds_inspection_budget'
                break
            if not line.endswith(b'\n'):
                reason = 'unterminated_record'
                break
            try:
                text = line.decode('utf-8')
                if text.isspace():  # Match the guard's decoded, nonempty record count.
                    offset += len(line)
                    continue
                row = decoder.decode(text)
                if not isinstance(row, dict) or 'event_hash' not in row:
                    reason = 'invalid_record_schema'
                    break
                # Fetching the signed fields also checks presence, without building sets per row.
                try:
                    signed = {key: row[key] for key in SIGNED_FIELDS}
                except KeyError:
                    reason = 'invalid_record_schema'
                    break
                expected = hashlib.sha256(AgentSecurityGuard._canonical(signed).encode('utf-8')).hexdigest()
                if row['previous_hash'] != head or not hmac.compare_digest(str(row['event_hash']), expected):
                    reason = 'chain_or_event_hash_mismatch'
                    break
            except (ValueError, TypeError, UnicodeError, RecursionError):
                reason = 'invalid_record_encoding_or_json'
                break
            head = row['event_hash']
            records += 1
            offset += len(line)
            if on_verified_record is not None:
                on_verified_record(records, row)
    # Include the final digest read in the stability check.
    input_sha256 = file_sha(path)
    after = path.stat()
    if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
        raise ValueError('Audit file changed during inspection; stop its writer first')
    return {'schema_version': 'zhiyan-audit-prefix-inspection-v1',
            'input_sha256': input_sha256, 'input_bytes': after.st_size,
            'valid_prefix_bytes': offset, 'valid_prefix_records': records,
            'prefix_chain_head': head, 'complete_chain_valid': reason is None,
            'first_error': reason, 'suffix_bytes': after.st_size - offset,
            'original_modified': False, 'missing_records_recovered': False,
            'business_actions_replayed': False}


def export_prefix(path: Path, output: Path):
    report = inspect(path)
    if report['input_bytes'] and not report['valid_prefix_records'] and not report['complete_chain_valid']:
        raise ValueError('No verified event prefix; refusing to create a reset history')
    if output.exists():
        raise ValueError('Preserve existing output; choose a new directory')
    output.mkdir(parents=True)
    candidate = output / 'candidate_events.jsonl'
    quarantine = output / 'unverified_suffix.bin'
    with path.open('rb') as source, candidate.open('xb') as destination:
        remaining = report['valid_prefix_bytes']
        while remaining:
            chunk = source.read(min(65536, remaining))
            if not chunk:
                raise ValueError('Input shortened during export')
            destination.write(chunk)
            remaining -= len(chunk)
        with quarantine.open('xb') as suffix:
            shutil.copyfileobj(source, suffix, length=65536)
    if file_sha(path) != report['input_sha256']:
        raise ValueError('Input changed during export; do not use the exported files')
    report.update(candidate_sha256=file_sha(candidate), suffix_sha256=file_sha(quarantine),
                  candidate_chain_valid=AgentSecurityGuard._verify_audit_file(candidate),
                  scope='Verified prefix only; damaged/later/volatile records are not recovered')
    (output / 'inspection.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--report', type=Path)
    parser.add_argument('--export-valid-prefix', type=Path)
    args = parser.parse_args()
    if args.export_valid_prefix:
        report = export_prefix(args.input, args.export_valid_prefix)
    else:
        report = inspect(args.input)
    if args.report:
        if args.report.exists() or args.report.resolve() == args.input.resolve():
            parser.error('Never overwrite existing reports or the input')
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with args.report.open('x', encoding='utf-8') as handle:
            json.dump(report, handle, ensure_ascii=False, indent=2)
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
