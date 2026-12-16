"""Local availability checks. No speed tests, TUN or system proxy changes."""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import hashlib
import html
import http.client
import ipaddress
import json
import os
import queue
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'python'))
import alive_test as engine

CREATE_HIDDEN = getattr(subprocess, 'CREATE_NO_WINDOW', 0) | getattr(subprocess, 'BELOW_NORMAL_PRIORITY_CLASS', 0)
STOP = threading.Event()
DEEP_CHECKS = False
MEDIA_BYTE_LIMIT = 4 * 1024 * 1024
MEDIA_WORKERS = 4
MEDIA_SLOTS = threading.BoundedSemaphore(MEDIA_WORKERS)
NODE_PORTS = queue.Queue()
for _port in engine._PORT_POOL:
    NODE_PORTS.put(_port)
PROFILE_VERSION = 6
EXIT_IP_ENDPOINTS = (
    'https://api.ipify.org',
    'https://icanhazip.com',
    'https://api.ip.sb/ip',
)
POOLS = ('pool_bs.txt', 'pool_chs.txt')
TARGETS = (
    ('telegram', 'https://telegram.org/', {200, 301, 302, 307, 308}, True),
    ('openai_api', 'https://api.openai.com/v1/models', {200, 401}, False),
    ('claude', 'https://claude.ai/', {200, 301, 302, 307, 308}, False),
    ('gemini', 'https://gemini.google.com/', {200, 301, 302, 307, 308}, False),
)


def classify(code, exit_code, allowed):
    # A capped body is deliberate: availability checks must never become speed tests.
    if code in allowed and exit_code in (0, 63):
        return 'available'
    if code in (401, 403, 429):
        return 'restricted'
    if code:
        return 'http_error'
    return 'network_error'


def safe_public_host(host):
    addresses = {info[4][0] for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
    return bool(addresses) and all(ipaddress.ip_address(ip).is_global for ip in addresses)


def telegram_media_probe(port, timeout):
    # Waiting for a media slot does not consume the network probe timeout.
    while not MEDIA_SLOTS.acquire(timeout=.2):
        if STOP.is_set():
            raise InterruptedError('Stopped')
    try:
        if STOP.is_set():
            raise InterruptedError('Stopped')
        return _telegram_media_probe(port, timeout)
    finally:
        MEDIA_SLOTS.release()


def _telegram_media_probe(port, timeout):
    """Check actual MP4 bytes via the same SOCKS tunnel; never calculate throughput."""
    from runtime.netsocks import _socks_https_get_body, _socks_open_connection
    from checkers.tg_media import extract_tg_video_urls, _channel_page_url_for_pagination
    channel = 'https://t.me/s/peppe_poppo'
    urls = []
    for _ in range(2):
        parsed = urlsplit(channel)
        path = parsed.path + ('?' + parsed.query if parsed.query else '')
        ok, page, status = _socks_https_get_body('127.0.0.1', port, 't.me', 443, 't.me', path,
                                              timeout, max_bytes=512 * 1024)
        if not ok or status != 200:
            return {'passed': False, 'reason': 'channel_unreachable', 'page_status': status}
        text = page.decode('utf-8', 'replace')
        urls = extract_tg_video_urls(text)
        if urls:
            break
        previous = _channel_page_url_for_pagination(channel, text)
        if not previous:
            break
        channel = previous
    if not urls:
        return {'passed': False, 'reason': 'no_video_in_preview'}
    for media_url in urls[:2]:
        parsed = urlsplit(media_url)
        host = (parsed.hostname or '').lower()
        if parsed.scheme != 'https' or not host.endswith('.telesco.pe'):
            continue
        raw = None
        tls = None
        try:
            raw = _socks_open_connection('127.0.0.1', port, host, 443, timeout)
            if raw is None:
                continue
            tls = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
            raw = None
            tls.settimeout(8)
            path = parsed.path + ('?' + parsed.query if parsed.query else '')
            tls.sendall((f'GET {path} HTTP/1.1\r\nHost: {host}\r\nRange: bytes=0-{MEDIA_BYTE_LIMIT - 1}\r\n'
                         'Accept-Encoding: identity\r\nConnection: close\r\n\r\n').encode('ascii'))
            response = http.client.HTTPResponse(tls)
            response.begin()
            if response.status not in (200, 206):
                continue
            try:
                length = int(response.getheader('Content-Length') or 0)
            except (ValueError, TypeError):
                length = 0
            target_bytes = min(MEDIA_BYTE_LIMIT, length) if length > 0 else MEDIA_BYTE_LIMIT
            body = bytearray()
            deadline = time.monotonic() + 25
            tls.settimeout(6)
            while len(body) < target_bytes and time.monotonic() < deadline and not STOP.is_set():
                part = response.read1(min(65536, target_bytes - len(body)))
                if not part:
                    break
                body.extend(part)
            # A login/anti-bot HTML page cannot pass as a video download.
            passed = len(body) >= target_bytes >= 16384 and b'ftyp' in body[:64]
            if passed:
                return {'passed': True, 'reason': 'mp4_bytes_received', 'bytes_received': len(body),
                        'http_code': response.status, 'byte_limit': MEDIA_BYTE_LIMIT}
        except (OSError, ssl.SSLError, http.client.HTTPException):
            pass
        finally:
            if tls is not None:
                tls.close()
            if raw is not None:
                raw.close()
    return {'passed': False, 'reason': 'video_bytes_unavailable_or_stalled', 'byte_limit': MEDIA_BYTE_LIMIT}


def exit_geo_export(working, membership, report, log):
    """Name passed nodes by measured egress IPs, never their relay/CDN endpoint."""
    import refresh_subs as rs
    from subgen.geo import country_flag, set_node_name
    parsed = [(url, engine.parse_node_link(url)) for url in working]
    if any(node is None for _, node in parsed):
        raise ValueError('Invalid passed configuration')
    cache_path = ROOT / 'data/home-exit-geo-cache.json'
    loaded = rs._geo_cache_seed_and_load(cache_path, log)
    rows_by_id = {row['id']: row for row in report['nodes']}
    exits_by_id = {}
    for original, _node in parsed:
        identity = hashlib.sha256(original.encode()).hexdigest()[:12]
        row = rows_by_id.get(identity)
        addresses = set()
        if row is not None:
            for observation in row.get('rounds', []):
                if not observation.get('passed') or not observation.get('ip_changed'):
                    continue
                try:
                    address = ipaddress.ip_address(observation.get('exit_ip', ''))
                except ValueError:
                    continue
                if address.is_global and str(address) != report.get('home_ip'):
                    addresses.add(str(address))
        exits_by_id[identity] = addresses
    unique_ips = set().union(*exits_by_id.values()) if exits_by_id else set()
    geo = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        tasks = {pool.submit(rs._geoip_lookup_ip, ip, 6): ip for ip in unique_ips}
        for future in concurrent.futures.as_completed(tasks):
            if STOP.is_set():
                raise InterruptedError('Stopped')
            geo[tasks[future]] = future.result()
    rs._geo_cache_flush(cache_path, loaded, log)
    emitted = []
    mapped = {}
    corrected = unknown = 0
    for original, node in parsed:
        identity = hashlib.sha256(original.encode()).hexdigest()[:12]
        row = rows_by_id.get(identity)
        addresses = exits_by_id[identity]
        codes = {geo[ip][0] for ip in addresses}
        known = {code for code in codes if len(code) == 2 and code.isascii() and code.isalpha()}
        if len(known) != 1 or known != codes:
            unknown += 1
            if row is not None:
                row['exported'] = False
                row['export_reason'] = ('missing_exit_ip' if not addresses else
                                        'exit_country_changed' if len(known) > 1 else 'geo_unknown')
            continue
        code = next(iter(known)).upper()
        name = f'{country_flag(code)} {code} peppo'
        corrected += node.name != name
        set_node_name(node, name)
        families = {'bs'} if code == 'RU' else set(membership.get(original, {'bs'}))
        mapped.setdefault(node.raw_url, set()).update(families)
        emitted.append(node.raw_url)
        if row is not None:
            row.update(exported=True, country=code, name=node.name,
                       country_source='measured_exit_ip_geo', exit_ips=sorted(addresses), pools=sorted(families))
            row.pop('export_reason', None)
    log(f'Гео выхода: {len(emitted)} узлов; переименовано: {corrected}; неизвестная/меняющаяся страна: {unknown}.')
    return list(dict.fromkeys(emitted)), mapped


def telegram_api_probe(port, timeout):
    from runtime.netsocks import _socks_https_head_status
    from runtime.types import TELEGRAM_API_HEAD_TARGET

    result = _socks_https_head_status('127.0.0.1', port, *TELEGRAM_API_HEAD_TARGET, timeout)
    if result is None:
        return {'passed': False, 'http_code': None, 'latency_ms': None}
    code, latency = result
    return {'passed': code in (200, 302), 'http_code': code, 'latency_ms': round(latency, 1)}


def deep_availability(port, timeout):
    from checkers.blocked_services import _run_services_check
    from checkers.telegram_pro import _socks_mtproto_auth, TELEGRAM_MT_PROTO_DCS
    api = telegram_api_probe(port, timeout)
    if not api['passed']:
        return {'passed': False, 'telegram_api': api, 'voice_call_tested': False}
    auth = any(_socks_mtproto_auth('127.0.0.1', port, host, target_port, timeout)
               for host, target_port in TELEGRAM_MT_PROTO_DCS[:2])
    media = telegram_media_probe(port, timeout)
    services = _run_services_check('127.0.0.1', port, timeout, excluded_services=('youtube',))
    return {'passed': auth and media['passed'] and services.accepted,
            'telegram_api': api, 'telegram_mtproto': auth, 'telegram_media': media,
            'services': services.row(), 'voice_call_tested': False}


def curl_probe(url, proxy_port=None, *, body=False, timeout=8):
    if STOP.is_set():
        raise InterruptedError('Stopped')
    curl = ROOT / 'bin' / 'home-curl.exe'
    with tempfile.TemporaryDirectory(prefix='subgen-http-') as directory:
        output = Path(directory) / 'body'
        args = [str(curl), '--silent', '--show-error', '--noproxy', '*',
                '--connect-timeout', str(min(4, timeout)), '--max-time', str(timeout),
                '--max-filesize', '65536', '--range', '0-4095',
                '--output', str(output), '--write-out', '%{http_code} %{time_appconnect} %{time_starttransfer}',
                '--user-agent', 'SubGenerator-Home-Availability/1.0']
        if proxy_port is not None:
            # Explicit SOCKS must override all inherited proxy and NO_PROXY settings.
            args[args.index('--noproxy') + 1] = ''
            args += ['--proxy', f'socks5h://127.0.0.1:{proxy_port}']
        args.append(url)
        started = time.monotonic()
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                creationflags=CREATE_HIDDEN)
        try:
            while proc.poll() is None:
                if STOP.wait(.1):
                    raise InterruptedError('Stopped')
                if time.monotonic() - started > timeout + 3:
                    raise TimeoutError('Probe timeout')
            stdout, stderr = proc.communicate()
            parts = stdout.decode('utf-8', 'replace').strip().split()
            code = int(parts[0]) if len(parts) == 3 and parts[0].isdigit() else 0
            result = {'http_code': code, 'curl_exit': proc.returncode,
                      'error': stderr.decode('utf-8', 'replace').strip()[:320],
                      'tls_ms': round(float(parts[1]) * 1000, 1) if len(parts) == 3 else None,
                      'ttfb_ms': round(float(parts[2]) * 1000, 1) if len(parts) == 3 else None}
            content = output.read_text(encoding='utf-8', errors='replace') if body and output.exists() else ''
            return result, content
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.communicate()


def probe_exit_ip(port, own_ip, timeout):
    """Try independent IP endpoints over this node's same SOCKS listener."""
    attempts = []
    for endpoint in EXIT_IP_ENDPOINTS:
        if STOP.is_set():
            raise InterruptedError('Stopped')
        try:
            probe, content = curl_probe(endpoint, port, body=True, timeout=timeout)
        except InterruptedError:
            raise
        except (TimeoutError, OSError) as exc:
            probe, content = {'http_code': 0, 'curl_exit': None, 'error_type': type(exc).__name__}, ''
        probe = dict(probe, endpoint=endpoint)
        try:
            address = ipaddress.ip_address(content.strip())
            exit_ip = str(address) if address.is_global else None
        except ValueError:
            exit_ip = None
        ok = probe.get('http_code') == 200 and probe.get('curl_exit') == 0 and exit_ip is not None
        attempts.append(dict(probe, valid_ip=ok))
        if ok:
            # A confirmed direct-IP leak must not be hidden by another endpoint.
            return probe, exit_ip, attempts
    return attempts[-1], None, attempts


def ensure_direct_rules():
    """Refuse ambiguous tests rather than silently testing through the user's VPN."""
    core_path = Path(os.environ.get('APPDATA', '')) / 'karing/karing/service_core.json'
    if not core_path.exists():
        raise RuntimeError('Не найден активный конфиг Karing: сначала выполните настройку домашнего режима.')
    core = json.loads(core_path.read_text(encoding='utf-8-sig'))
    needed = {str(ROOT / 'bin' / name).casefold() for name in ('home-curl.exe', 'xray.exe', 'sing-box.exe')}
    found = set()

    def walk(rules, inherited=None):
        for rule in rules:
            outbound = rule.get('outbound', inherited)
            if outbound == 'direct_out':
                found.update(str(p).casefold() for p in rule.get('process_path', []))
            walk(rule.get('rules', []), outbound)
    walk(core.get('route', {}).get('rules', []))
    if not needed.issubset(found):
        raise RuntimeError('Нет подтверждённых DIRECT-правил Karing для тестовых программ. Проверка отменена, чтобы исключить VPN внутри VPN.')


def fetch_pools(directory, log):
    paths = []
    for name in POOLS:
        destination = directory / name
        url = f'https://raw.githubusercontent.com/pengvench/sub_generator/main/data/{name}'
        # Fetch is a bounded public download, not an imported executable or script.
        fetched = False
        for route, proxy_args in (('direct', ['--noproxy', '*']),
                                  ('source-fetch VPN fallback', ['--proxy', 'http://127.0.0.1:3066', '--noproxy', ''])):
            args = [str(ROOT / 'bin/home-curl.exe'), '--fail', '--silent', '--show-error',
                    '--connect-timeout', '6', '--max-time', '25',
                    '--max-filesize', str(16 * 1024 * 1024), '--output', str(destination)] + proxy_args + [url]
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    creationflags=CREATE_HIDDEN)
            try:
                started = time.monotonic()
                while proc.poll() is None:
                    if STOP.wait(.15):
                        raise InterruptedError('Stopped')
                    if time.monotonic() - started > 30:
                        raise TimeoutError('Pool fetch timeout')
                if not proc.returncode and destination.exists() and destination.stat().st_size:
                    log(f'{name}: {route}')
                    fetched = True
                    break
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
        if not fetched:
            raise RuntimeError(f'Не удалось получить {name}; прежние результаты сохранены.')
        paths.append(destination)
        log(f'Получен публичный пул {name}')
    return paths


def check_node(url, own_ip, rounds, timeout):
    # Hold one unique SOCKS port for this node's entire lifetime. A cyclic
    # allocator can otherwise wrap past a slow node when concurrency increases.
    while True:
        if STOP.is_set():
            raise InterruptedError('Stopped')
        try:
            port = NODE_PORTS.get(timeout=.2)
            break
        except queue.Empty:
            continue
    try:
        return _check_node(url, own_ip, rounds, timeout, port)
    finally:
        NODE_PORTS.put(port)


def _check_node(url, own_ip, rounds, timeout, port):
    node = engine.parse_node_link(url)
    result = {'id': hashlib.sha256(url.encode()).hexdigest()[:12], 'status': 'unsupported', 'rounds': []}
    if not node:
        return result
    result.update(host=node.host, port=node.port, protocol=node.protocol)
    try:
        if not safe_public_host(node.host):
            result['status'] = 'private_address_rejected'
            return result
    except OSError:
        result['status'] = 'dns_error'
        return result
    config, _ = engine.sing_box_full_config(node, '127.0.0.1', port)
    binary = ROOT / 'bin/sing-box.exe'
    if config is None:
        config, _ = engine._build_xray_config(node, port)
        binary = ROOT / 'bin/xray.exe'
    if config is None:
        return result
    with tempfile.TemporaryDirectory(prefix='subgen-node-') as directory:
        path = Path(directory) / 'config.json'
        path.write_text(json.dumps(config), encoding='utf-8')
        proc = subprocess.Popen([str(binary), 'run', '-c' if binary.name == 'xray.exe' else '--config', str(path)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                creationflags=CREATE_HIDDEN)
        try:
            if not engine._wait_for_socks5(port, 6):
                result['status'] = 'core_start_failed'
                return result
            for index in range(rounds):
                if STOP.is_set():
                    raise InterruptedError('Stopped')
                ip_probe, exit_ip, ip_attempts = probe_exit_ip(port, own_ip, timeout)
                row = {'exit_ip': exit_ip, 'ip_probe': ip_probe, 'ip_attempts': ip_attempts, 'services': {}}
                ip_ok = ip_probe['http_code'] == 200 and exit_ip is not None and exit_ip != own_ip
                row['ip_changed'] = ip_ok
                if ip_ok:
                    for name, url_target, allowed, required in TARGETS:
                        probe, _ = curl_probe(url_target, port, timeout=timeout)
                        probe['status'] = classify(probe['http_code'], probe['curl_exit'], allowed)
                        probe['required'] = required
                        row['services'][name] = probe
                row['passed'] = ip_ok and all(row['services'].get(name, {}).get('status') == 'available'
                                             for name, _, _, required in TARGETS if required)
                result['rounds'].append(row)
                if not row['passed']:
                    break
                if index + 1 < rounds and STOP.wait(1):
                    raise InterruptedError('Stopped')
            passes = sum(r['passed'] for r in result['rounds'])
            result['status'] = 'stable' if passes == rounds else 'unstable' if passes else 'unavailable'
            if DEEP_CHECKS and result['status'] == 'stable':
                result['deep'] = deep_availability(port, timeout)
                if not result['deep']['passed']:
                    result['status'] = 'deep_check_failed'
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    return result


def write_results(directory, report, working):
    (directory / 'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    rows = []
    for result in report['nodes']:
        services = []
        for name, *_ in TARGETS:
            count = sum(r['services'].get(name, {}).get('status') == 'available' for r in result['rounds'])
            services.append(f'{name}: {count}/{report["rounds"]}')
        rows.append('<tr><td>' + html.escape(result['id']) + '</td><td>' + html.escape(result['status'])
                    + '</td><td>' + html.escape('; '.join(services)) + '</td></tr>')
    page = '<!doctype html><meta charset="utf-8"><title>Домашняя проверка VPN</title><style>body{font:16px system-ui;margin:30px;background:#151515;color:#eee}td,th{padding:10px;border-bottom:1px solid #555}table{border-collapse:collapse}</style><h1>Проверка из домашней сети</h1><p>Без замеров скорости. stable — Telegram доступен во всех раундах; проверка YouTube отключена. restricted — сайт ответил, но ограничил доступ. OpenAI 401 подтверждает доступность API, а не работу аккаунта. Это срез текущей домашней сети, не гарантия работы на мобильной сети.</p><table><tr><th>Узел</th><th>Результат</th><th>Сервисы</th></tr>' + ''.join(rows) + '</table>'
    (directory / 'report.html').write_text(page, encoding='utf-8')
    # Never mix last known working results with failed or interrupted runs.
    (directory / 'working.txt').write_text('\n'.join(working) + ('\n' if working else ''), encoding='utf-8')
    (directory / 'subscription.txt').write_text(base64.b64encode('\n'.join(working).encode()).decode(), encoding='ascii')


def _run(args, log=print):
    global DEEP_CHECKS
    DEEP_CHECKS = bool(getattr(args, 'deep_checks', False))
    STOP.clear()
    ensure_direct_rules()
    directory = ROOT / 'data/home_runs' / datetime.now().strftime('%Y%m%d-%H%M%S')
    directory.mkdir(parents=True, exist_ok=False)
    paths = [Path(p) for p in args.input] if args.input else fetch_pools(directory, log)
    if not args.input:
        from home_extra_sources import collect
        paths.extend(collect(directory, ROOT, STOP, log))
    urls = []
    seen = set()
    pool_membership = {}
    for path in paths:
        text = path.read_text(encoding='utf-8-sig')
        for url in engine._node_links_from_text(text):
            family = 'chs' if 'chs' in path.stem else 'bs'
            pool_membership.setdefault(url, set()).add(family)
            if url not in seen:
                seen.add(url)
                urls.append(url)
    if not urls:
        raise RuntimeError('Во входных файлах нет конфигураций VPN.')
    if args.max_nodes:
        # Mix both pools instead of silently testing only the first pool's head.
        step = max(1, len(urls) // args.max_nodes)
        urls = urls[::step][:args.max_nodes]
    probe, own_ip, baseline_attempts = probe_exit_ip(None, None, args.timeout)
    if own_ip is None:
        raise RuntimeError('Не удалось определить прямой IP домашней сети; тест остановлен.')
    if probe['http_code'] != 200:
        raise RuntimeError('Ошибка проверки прямого выхода.')
    log(f'Узлов: {len(urls)}; повторов: {args.rounds}; одновременно: {args.workers}; медиа: {MEDIA_WORKERS}. Замеров скорости нет.')
    report = {'started': datetime.now(timezone.utc).isoformat(), 'home_ip': own_ip,
              'network_note': 'Home network with current router configuration; Karing test processes DIRECT.',
              'rounds': args.rounds, 'speed_tests': False, 'deep_checks': DEEP_CHECKS,
              'profile_version': PROFILE_VERSION, 'media_byte_limit': MEDIA_BYTE_LIMIT,
              'workers': args.workers, 'media_workers': MEDIA_WORKERS, 'youtube_check': False,
              'exit_ip_endpoints': list(EXIT_IP_ENDPOINTS), 'baseline_ip_attempts': baseline_attempts,
              'geo_renaming': 'exit_ip' if DEEP_CHECKS else 'none', 'nodes': []}
    working = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(check_node, url, own_ip, args.rounds, args.timeout): url for url in urls}
        try:
            for future in concurrent.futures.as_completed(futures):
                try:
                    result = future.result()
                except InterruptedError:
                    raise
                except Exception as exc:
                    result = {'id': hashlib.sha256(futures[future].encode()).hexdigest()[:12],
                              'status': 'check_error', 'error_type': type(exc).__name__, 'rounds': []}
                report['nodes'].append(result)
                result['pools'] = sorted(pool_membership.get(futures[future], {'bs'}))
                if result['status'] == 'stable':
                    working.append(futures[future])
                log(f'{len(report["nodes"])}/{len(urls)}: {result["id"]} — {result["status"]}')
        except BaseException:
            STOP.set()
            for future in futures:
                future.cancel()
            report['interrupted'] = True
            write_results(directory, report, working)
            raise
    report['finished'] = datetime.now(timezone.utc).isoformat()
    if DEEP_CHECKS:
        working, pool_membership = exit_geo_export(working, pool_membership, report, log)
    write_results(directory, report, working)
    families = {family: [url for url in working if family in pool_membership.get(url, set())]
                for family in ('bs', 'chs')}
    (directory / 'working_bs.txt').write_text('\n'.join(families['bs']), encoding='utf-8')
    (directory / 'working_chs.txt').write_text('\n'.join(families['chs']), encoding='utf-8')
    log(f'Готово. Стабильных: {len(working)}. Отчёт: {directory / "report.html"}')
    return directory


def run(args, log=print):
    # Two app windows must not reuse each other's temporary SOCKS listeners.
    import msvcrt
    lock_path = ROOT / 'data/home-test.lock'
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open('a+b') as lock:
        if lock_path.stat().st_size == 0:
            lock.write(b'0')
            lock.flush()
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            raise RuntimeError('Домашняя проверка уже запущена в другом окне.')
        try:
            return _run(args, log)
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', action='append', default=[], help='Local pool instead of GitHub download')
    parser.add_argument('--max-nodes', type=int, default=100)
    parser.add_argument('--workers', type=int, default=32)
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--timeout', type=float, default=8)
    parser.add_argument('--cli', action='store_true')
    parser.add_argument('--deep-checks', action='store_true', help='MTProto, Telegram media bytes and PC service checks; no speed tests')
    args = parser.parse_args()
    if args.max_nodes < 0 or not 1 <= args.workers <= 32 or not 1 <= args.rounds <= 5 or not 1 <= args.timeout <= 20:
        parser.error('Invalid bounds')
    try:
        run(args)
    except KeyboardInterrupt:
        STOP.set()
        return 130
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
