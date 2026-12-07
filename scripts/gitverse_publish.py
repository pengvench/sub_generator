"""Mirror finished home-tested subscription files to GitVerse alive, without force pushes."""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

import home_background as source

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data'
REPO = DATA / 'gitverse-publisher.git'
QUEUE = DATA / 'gitverse-publish-queue'
STATE = DATA / 'gitverse-publish-state.json'
LOCK = DATA / 'gitverse-publish.lock'
REMOTE = 'https://gitverse.ru/cup_of_hat/sub_generator.git'
REF = 'refs/remotes/origin/alive'
FILES = {'bs': 'subs.txt', 'chs': 'subs_chs.txt', 'all': 'subs_all.txt'}


def now():
    return datetime.now(timezone.utc).isoformat()


def git(*args, data=None, index=None):
    env = os.environ.copy()
    env.update(GIT_TERMINAL_PROMPT='0', GCM_INTERACTIVE='Never')
    if index:
        env['GIT_INDEX_FILE'] = str(index)
    command = ['git', '-c', 'credential.interactive=never', '--git-dir', str(REPO), *args]
    proc = subprocess.run(command, input=data, capture_output=True, env=env,
                          timeout=90, creationflags=source.checks.CREATE_HIDDEN)
    if proc.returncode:
        # Do not put credential-helper output into logs/status.
        raise RuntimeError(f'Git {args[0]} failed ({proc.returncode})')
    return proc.stdout


def validate_payload(payload):
    if len(payload) > 16 * 1024 * 1024:
        raise ValueError('Oversized subscription')
    decoded = base64.b64decode(payload.strip(), validate=True).decode('utf-8')
    encoded = source.validate_and_encode(decoded)
    if encoded is None:
        raise ValueError('Empty subscription')
    return encoded[0], encoded[1]


def stage_finished_results():
    state = source.load_status()
    # A run updates several raw files before writing its final status. Read only
    # complete generations; a private queue retains a finished generation for retry.
    if state.get('running') or state.get('phase') != 'published':
        return
    candidates = {}
    for family, name in FILES.items():
        metadata = state.get('families', {}).get(family, {})
        path = source.PUBLISH / name
        if metadata.get('count', 0) > 0 and path.exists():
            payload, count = validate_payload(path.read_bytes())
            if count != metadata['count']:
                return
            candidates[name] = payload
    # Re-read status to avoid taking a snapshot across a new check/publish start.
    after = source.load_status()
    if after.get('running') or after.get('last_finished') != state.get('last_finished'):
        return
    if candidates:
        QUEUE.mkdir(parents=True, exist_ok=True)
        for name, payload in candidates.items():
            source.atomic_write(QUEUE / name, payload)
        source.atomic_write(QUEUE / 'ready.json', json.dumps({
            'source_finished': state.get('last_finished'),
            'files': {name: hashlib.sha256(value).hexdigest() for name, value in candidates.items()},
        }).encode('utf-8'))


def queued_files():
    marker = QUEUE / 'ready.json'
    if not marker.exists():
        return {}
    manifest = json.loads(marker.read_text(encoding='utf-8'))
    result = {}
    for name, digest in manifest.get('files', {}).items():
        if name not in FILES.values():
            raise ValueError('Unexpected publication path')
        payload = (QUEUE / name).read_bytes()
        if hashlib.sha256(payload).hexdigest() != digest:
            raise ValueError('Queue changed while being read')
        result[name] = validate_payload(payload)[0]
    return result


def init_repo():
    if not REPO.exists():
        proc = subprocess.run(['git', 'init', '--bare', str(REPO)], capture_output=True,
                              timeout=30, creationflags=source.checks.CREATE_HIDDEN)
        if proc.returncode:
            raise RuntimeError('Cannot create publication repository')
        git('remote', 'add', 'origin', REMOTE)
        git('config', 'user.name', 'TETTA Home Publisher')
        git('config', 'user.email', 'tetta-home@localhost')
    if git('remote', 'get-url', 'origin').decode().strip() != REMOTE:
        raise ValueError('Unexpected publication destination')


def prepare_commit(payloads):
    # Only the local remote-tracking ref may move backward when the old CI has
    # rewritten history. The eventual remote push is always a normal fast-forward.
    remote_branch = git('ls-remote', 'origin', 'refs/heads/alive').strip()
    parent = None
    if remote_branch:
        git('fetch', '--depth=1', '--no-tags', 'origin', '+refs/heads/alive:' + REF)
        parent = git('rev-parse', REF).decode().strip()
    changed = {}
    for name, payload in payloads.items():
        try:
            old = git('show', f'{REF}:{name}') if parent else b''
        except RuntimeError:
            old = b''
        if old != payload:
            changed[name] = payload
    if not changed:
        return None
    # Use a private temporary index, with the complete remote tree as its base.
    # No checkout/reset, and no paths from logs, keys, source code or CI are added.
    with tempfile.TemporaryDirectory(prefix='subgen-git-index-') as directory:
        index = Path(directory) / 'index'
        git('read-tree', REF if parent else '--empty', index=index)
        for name, payload in changed.items():
            blob = git('hash-object', '-w', '--stdin', data=payload).decode().strip()
            git('update-index', '--add', '--cacheinfo', f'100644,{blob},{name}', index=index)
        tree = git('write-tree', index=index).decode().strip()
        parent_args = ['-p', parent] if parent else []
        commit = git('commit-tree', tree, *parent_args, '-m', f'alive: home-network verified refresh {now()}').decode().strip()
    paths = set(git('diff-tree', '--root', '--no-commit-id', '--name-only', '-r', commit).decode().splitlines())
    if not paths or not paths.issubset(set(FILES.values())):
        raise ValueError('Publication commit contains unexpected files')
    return commit


def synchronize(payloads, *, dry_run=False):
    init_repo()
    for attempt in range(3):
        commit = prepare_commit(payloads)
        if commit is None:
            return 'up_to_date', None
        try:
            args = ['push'] + (['--dry-run'] if dry_run else [])
            git(*args, 'origin', commit + ':refs/heads/alive')
            if not dry_run:
                remote = git('ls-remote', 'origin', 'refs/heads/alive').decode().split()[0]
                if remote != commit:
                    raise RuntimeError('Remote changed immediately after publication')
            return ('dry_run_ready' if dry_run else 'published'), commit
        except RuntimeError:
            if attempt == 2:
                raise
            time.sleep(2)


def main():
    global REPO, QUEUE, STATE, REMOTE, LOCK
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', choices=('gitverse', 'github'), default='gitverse')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--check-current-remote', action='store_true', help='Validate access using existing remote files; never changes GitVerse')
    args = parser.parse_args()
    if args.target == 'github':
        REPO = DATA / 'github-publisher.git'
        QUEUE = DATA / 'github-publish-queue'
        STATE = DATA / 'github-publish-state.json'
        LOCK = DATA / 'github-publish.lock'
        REMOTE = 'https://github.com/pengvench/sub_generator.git'
    import msvcrt
    DATA.mkdir(exist_ok=True)
    with LOCK.open('a+b') as lock:
        if lock.tell() == 0:
            lock.write(b'0')
            lock.flush()
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            return 0
        state = {'checked': now(), 'branch': 'alive'}
        try:
            if args.check_current_remote:
                init_repo()
                git('fetch', '--depth=1', '--no-tags', 'origin', '+refs/heads/alive:' + REF)
                parent = git('rev-parse', REF).decode().strip()
                tree = git('rev-parse', REF + '^{tree}').decode().strip()
                proposed = git('commit-tree', tree, '-p', parent, '-m', 'Access check - dry run only').decode().strip()
                git('push', '--dry-run', 'origin', proposed + ':refs/heads/alive')
                state['result'] = 'access_dry_run_ok'
            else:
                stage_finished_results()
                payloads = queued_files()
                if not payloads:
                    state['result'] = 'waiting_for_finished_checks'
                else:
                    state['result'], state['commit'] = synchronize(payloads, dry_run=args.dry_run)
                    state['files'] = {name: hashlib.sha256(value).hexdigest() for name, value in payloads.items()}
            source.atomic_write(STATE, json.dumps(state, indent=2).encode('utf-8'))
            print(state['result'], flush=True)
            return 0
        except Exception as exc:
            state.update(result='failed', error_type=type(exc).__name__,
                         error=str(exc) if isinstance(exc, (ValueError, RuntimeError)) else 'See local diagnostic')
            source.atomic_write(STATE, json.dumps(state, indent=2).encode('utf-8'))
            print(f'{args.target} publication failed: {type(exc).__name__}; previous files preserved.', flush=True)
            return 1
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


if __name__ == '__main__':
    raise SystemExit(main())
