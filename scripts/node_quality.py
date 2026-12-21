"""Transparent ranking and repeat-failure history for checked VPN nodes.

The score follows the service-coverage + median-latency model used by
BunkerParser: four confirmed service groups contribute up to 60 points and
latency contributes up to 40. The score is diagnostic and orders candidates;
membership still requires a successful current check. History only prevents a
node that failed its previous check from returning after a single lucky pass.

Only one-way node IDs and non-secret diagnostics are persisted here.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import statistics
import tempfile

HISTORY_VERSION = 1
HISTORY_LIMIT = 20
LATENCY_BANDS = ((80.0, 40), (150.0, 35), (250.0, 30), (400.0, 22), (600.0, 15))
LATENCY_FLOOR = 8


def latency_points(value):
    """BunkerParser latency scale: 40 points at <=80 ms down to 8 after 600 ms."""
    try:
        milliseconds = float(value)
    except (TypeError, ValueError):
        return 0
    if not math.isfinite(milliseconds) or milliseconds <= 0:
        return 0
    for ceiling, points in LATENCY_BANDS:
        if milliseconds <= ceiling:
            return points
    return LATENCY_FLOOR


def _finish_score(tags, samples):
    distinct = {tag for tag in tags if tag}
    service_points = min(4, len(distinct)) * 15
    median_ms = round(float(statistics.median(samples)), 1) if samples else None
    points = latency_points(median_ms)
    return {
        'quality_score': min(100, service_points + points),
        'service_points': service_points,
        'latency_points': points,
        'median_latency_ms': median_ms,
        'confirmed_services': min(4, len(distinct)),
    }


def score_home_node(row):
    """Rank a home-check result without changing whether it is exported."""
    tags = set()
    samples = []
    for round_row in row.get('rounds', []):
        for name, probe in (round_row.get('services') or {}).items():
            if probe.get('status') == 'available':
                tags.add(name)
                try:
                    value = float(probe.get('ttfb_ms'))
                    if math.isfinite(value) and value > 0:
                        samples.append(value)
                except (TypeError, ValueError):
                    pass
    deep = row.get('deep') or {}
    if deep.get('passed'):
        tags.add('telegram_deep')
        extra = ((deep.get('services') or {}).get('services') or {})
        if any(item.get('passed') for item in extra.values()):
            tags.add('instagram_discord')
        try:
            api_ms = float((deep.get('telegram_api') or {}).get('latency_ms'))
            if math.isfinite(api_ms) and api_ms > 0:
                samples.append(api_ms)
        except (TypeError, ValueError):
            pass
    return _finish_score(tags, samples)


def _checked_tags_and_samples(rounds):
    tags = set()
    samples = []
    vendors = {
        'elevenlabs': ('elevenlabs_web', 'elevenlabs_api'),
        'gemini': ('gemini',),
        'chatgpt': ('chatgpt',),
        'telegram': ('telegram',),
    }
    accepted = {'LOGIN_REACHABLE', 'WEB_REACHABLE', 'AUTH_REQUIRED',
                'API_REACHABLE', 'MTPROTO_MEDIA_OK'}
    for round_row in rounds or []:
        services = round_row.get('services') or {}
        for vendor, names in vendors.items():
            if any((services.get(name) or {}).get('status') in accepted for name in names):
                tags.add(vendor)
        for name in ('elevenlabs_web', 'elevenlabs_api', 'gemini', 'chatgpt', 'telegram'):
            item = services.get(name) or {}
            if item.get('status') not in accepted:
                continue
            try:
                value = float(item.get('latency_ms'))
                if math.isfinite(value) and value > 0:
                    samples.append(value)
            except (TypeError, ValueError):
                pass
    return tags, samples


def score_checked_result(row):
    tags, samples = _checked_tags_and_samples(row.get('rounds'))
    return _finish_score(tags, samples)


def _atomic_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                         prefix='.' + path.name + '.', suffix='.tmp',
                                         delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(value, stream, ensure_ascii=False, separators=(',', ':'))
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def empty_history():
    return {'version': HISTORY_VERSION, 'nodes': {}}


def _append_observation(nodes, row, run, at):
    identity = str(row.get('id') or '')
    if not identity:
        return
    record = nodes.setdefault(identity, {'name': str(row.get('name') or '')[:120],
                                         'protocol': str(row.get('protocol') or '')[:24],
                                         'observations': []})
    record['name'] = str(row.get('name') or record.get('name') or '')[:120]
    record['protocol'] = str(row.get('protocol') or record.get('protocol') or '')[:24]
    observations = [item for item in record.get('observations', []) if item.get('run') != run]
    observations.append({'run': str(run), 'at': str(at), 'status': str(row.get('status') or 'UNKNOWN')})
    record['observations'] = observations[-HISTORY_LIMIT:]


def seed_history(reports_root, *, exclude_run=None):
    """Migrate evidence from completed local reports; no network or credentials."""
    history = empty_history()
    reports_root = Path(reports_root)
    if not reports_root.is_dir():
        return history
    for directory in sorted(path for path in reports_root.iterdir() if path.is_dir()):
        if exclude_run and directory.name == exclude_run:
            continue
        path = directory / 'service_report.json'
        try:
            report = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            continue
        if not report.get('complete'):
            continue
        at = report.get('finished') or report.get('started') or ''
        for row in report.get('nodes', []):
            if isinstance(row, dict):
                _append_observation(history['nodes'], row, directory.name, at)
    return history


def load_history(path, reports_root=None, *, exclude_run=None):
    path = Path(path)
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
        if value.get('version') == HISTORY_VERSION and isinstance(value.get('nodes'), dict):
            return value
    except (OSError, ValueError, AttributeError):
        pass
    return seed_history(reports_root, exclude_run=exclude_run) if reports_root else empty_history()


def apply_checked_quality(entries, *, history_path, reports_root, run):
    """Score a completed full run and update the rolling history atomically.

    A new node may enter on its first successful check. A returning node must
    have passed its previous check as well; after any failure it stays out for
    one run and must reconfirm stability. This removes short lucky rebounds
    without requiring every usable node to survive multiple pool rotations.
    """
    history = load_history(history_path, reports_root, exclude_run=run)
    nodes = history['nodes']
    stamp = datetime.now(timezone.utc).isoformat()
    for _url, row in entries:
        metrics = score_checked_result(row)
        row.update(metrics)
        identity = str(row.get('id') or '')
        prior = [item for item in nodes.get(identity, {}).get('observations', [])
                 if item.get('run') != run]
        prior_status = prior[-1].get('status') if prior else None
        eligible = row.get('status') == 'REACHABLE' and prior_status in (None, 'REACHABLE')
        row['publish_eligible'] = bool(eligible)
        if row.get('status') != 'REACHABLE':
            row['quality_gate'] = 'current_check_not_reachable'
        elif prior_status is None:
            row['quality_gate'] = 'new_node_current_pass'
        elif eligible:
            row['quality_gate'] = 'previous_and_current_pass'
        else:
            row['quality_gate'] = 'awaiting_reconfirmation_after_' + str(prior_status).lower()
        _append_observation(nodes, row, run, stamp)
    _atomic_json(history_path, history)
    return history


def quality_sort_key(pair):
    _url, row = pair
    eligible = row.get('publish_eligible', row.get('status') == 'REACHABLE')
    latency = row.get('median_latency_ms')
    return (not eligible, -(row.get('quality_score') or 0),
            latency if isinstance(latency, (int, float)) else float('inf'),
            str(row.get('id') or ''))
