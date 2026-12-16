"""Scheduled, low-priority availability checker and atomic local raw publisher."""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import threading
import time

import home_network_test as checks

ROOT = Path(__file__).resolve().parents[1]
PUBLISH = Path(r'N:\tetta prod\Подписки VPN')
STATUS = ROOT / 'data/home-background-status.json'
STOP_FILE = ROOT / 'data/home-background.stop'


def now():
    return datetime.now(timezone.utc).isoformat()


def atomic_write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_bytes(data)
    for attempt in range(5):
        try:
            os.replace(temporary, path)
            return
        except PermissionError:
            if attempt == 4:
                raise
            time.sleep(.2)


def load_status():
    try:
        return json.loads(STATUS.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {'families': {}}


def save_status(state):
    body = json.dumps(state, ensure_ascii=False, indent=2).encode('utf-8')
    atomic_write(STATUS, body)
    # Public status intentionally excludes local IP, paths, tokens and node details.
    public = {key: state[key] for key in ('running', 'phase', 'last_attempt', 'last_finished', 'families', 'processed', 'total', 'profile', 'workers', 'media_workers') if key in state}
    atomic_write(PUBLISH / 'status.json', json.dumps(public, ensure_ascii=False, indent=2).encode('utf-8'))


def validate_and_encode(text):
    lines = list(dict.fromkeys(line.strip() for line in text.splitlines() if line.strip()))
    if not lines:
        return None
    if any(checks.engine.parse_node_link(line) is None for line in lines):
        raise ValueError('Invalid node in publish candidate')
    return base64.b64encode(('\n'.join(lines) + '\n').encode('utf-8')), len(lines)


def publish(directory, state):
    report = json.loads((directory / 'report.json').read_text(encoding='utf-8'))
    if (report.get('interrupted') or not report.get('finished') or not report.get('deep_checks')
            or report.get('profile_version', 0) < checks.PROFILE_VERSION
            or report.get('geo_renaming') != 'exit_ip'):
        raise ValueError('Only finished deep-check runs may be published')
    updated = 0
    for family, name in (('bs', 'subs.txt'), ('chs', 'subs_chs.txt')):
        candidate = validate_and_encode((directory / f'working_{family}.txt').read_text(encoding='utf-8'))
        if candidate is None:
            continue
        data, count = candidate
        atomic_write(PUBLISH / name, data)
        state['families'][family] = {'count': count, 'updated': now()}
        updated += 1
    # Build the combined subscription from the files actually published; an empty
    # family keeps its last known good content, never an untested raw pool.
    combined = []
    for name in ('subs.txt', 'subs_chs.txt'):
        path = PUBLISH / name
        if path.exists():
            combined.extend(base64.b64decode(path.read_bytes(), validate=True).decode('utf-8').splitlines())
    candidate = validate_and_encode('\n'.join(combined))
    if updated and candidate:
        atomic_write(PUBLISH / 'subs_all.txt', candidate[0])
        state['families']['all'] = {'count': candidate[1], 'updated': now()}
    return updated


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--max-nodes', type=int, default=0)
    args = parser.parse_args()
    if args.max_nodes < 0:
        parser.error('max-nodes must be nonnegative')
    state = load_status()
    state.pop('error_type', None)
    state.update(running=True, phase='checking', last_attempt=now(), processed=0,
                 profile='telegram_api_media_4m_exit_ip_geo_no_youtube_ip_fallback',
                 workers=32, media_workers=checks.MEDIA_WORKERS)
    STOP_FILE.unlink(missing_ok=True)
    quit_monitor = threading.Event()

    def cancellation_monitor():
        while not quit_monitor.wait(1):
            if STOP_FILE.exists():
                checks.STOP.set()
    threading.Thread(target=cancellation_monitor, daemon=True).start()
    last_saved = 0.0

    def log(message):
        nonlocal last_saved
        print(message, flush=True)
        if message.startswith('Узлов: '):
            state['total'] = int(message.split(';')[0].split(':')[1].strip())
        if '/' in message.split(':')[0] and message.split('/')[0].isdigit():
            state['processed'] = int(message.split('/')[0])
        if time.monotonic() - last_saved >= 15:
            save_status(state)
            last_saved = time.monotonic()
    try:
        if not PUBLISH.parent.is_dir():
            raise RuntimeError('Cloud data drive unavailable; publication cancelled')
        save_status(state)
        directory = checks.run(argparse.Namespace(input=[], max_nodes=args.max_nodes, workers=32,
                                                  rounds=3, timeout=6, deep_checks=True), log)
        count = publish(directory, state)
        state.update(running=False, phase='published' if count else 'no_new_working_nodes', last_finished=now())
        save_status(state)
        print(f'Published families: {count}; previous nonempty subscriptions retained.', flush=True)
        return 0
    except InterruptedError:
        state.update(running=False, phase='stopped', last_finished=now())
        save_status(state)
        return 0
    except Exception as exc:
        state.update(running=False, phase='failed', last_finished=now(), error_type=type(exc).__name__)
        save_status(state)
        print(f'Background run failed: {type(exc).__name__}; previous subscriptions retained.', flush=True)
        return 1
    finally:
        quit_monitor.set()


if __name__ == '__main__':
    raise SystemExit(main())
