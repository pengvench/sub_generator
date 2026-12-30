#!/usr/bin/env python3
"""ElevenLabs availability audit of existing sub_generator subscriptions (Windows).
Place in sub_generator/scripts, alongside home_network_test and home_service_check.
No subscription publishing, Karing changes, speed tests, or authenticated requests.
"""
from __future__ import annotations
import argparse
import base64
import concurrent.futures as cf
import csv
import hashlib
import html
import json
import queue
import socket
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
SERVICES = ('elevenlabs_web', 'elevenlabs_api')
WEB_OK = {'LOGIN_REACHABLE', 'WEB_REACHABLE'}
API_OK = {'AUTH_REQUIRED', 'API_REACHABLE'}
BLOCK = {'REGION_BLOCK', 'LEGAL_BLOCK'}


def summarize(observations):
    if not observations:
        return 'UNKNOWN'
    pairs = [(r['services'].get(SERVICES[0], {}).get('status'),
              r['services'].get(SERVICES[1], {}).get('status')) for r in observations]
    passed = [w in WEB_OK and a in API_OK and r.get('ip_ok', False)
              for (w, a), r in zip(pairs, observations)]
    blocked = [bool({w, a} & BLOCK) and r.get('ip_ok', False)
               for (w, a), r in zip(pairs, observations)]
    if all(passed):
        return 'REACHABLE' if len({r['exit_ip'] for r in observations}) == 1 else 'EXIT_CHANGED'
    if all(blocked):
        return 'BLOCKED'
    if any(passed) or any(blocked):
        return 'MIXED'
    return 'UNKNOWN'


def acquire_port(h):
    # Existing checker and this audit share a Windows lock. Also skip ports
    # occupied by unrelated programs; keep each reservation until cleanup.
    skipped = []
    try:
        while not h.STOP.is_set():
            try:
                port = h.NODE_PORTS.get(timeout=.2)
            except queue.Empty:
                if skipped:
                    raise RuntimeError('No free test SOCKS port')
                continue
            try:
                with socket.socket() as s:
                    if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                    s.bind(('127.0.0.1', port))
            except OSError:
                skipped.append(port)
                continue
            return port
        raise InterruptedError('Stopped')
    finally:
        for port in skipped:
            h.NODE_PORTS.put(port)


def stop_core(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def probe_services(port, timeout, svc):
    curl = str(ROOT / 'bin/home-curl.exe')
    result = {}
    def one(name, url):
        r = svc.fetch(url, port, curl, timeout)
        status, reason = svc.classify(name, r)
        if name == 'elevenlabs_api' and status in API_OK:
            if (urlsplit(r['url']).hostname != 'api.elevenlabs.io'
                    or 'json' not in r.get('content_type', '').lower()):
                status, reason = 'UNKNOWN', 'Unexpected API response origin or content type'
        return {'status': status, 'reason': reason, 'http': r['code'],
                'final_url': svc.clean_url(r['url']),
                'redirects': [svc.clean_url(u) for u in r['redirects']]}
    for name in SERVICES:
        result[name] = one(name, svc.PROBES[name])
    # Public measurements report a JSON 404 on /v1/models even on an
    # unrestricted IP. Try a second read-only endpoint without credentials.
    api = result['elevenlabs_api']
    if api['status'] == 'UNKNOWN' and api['http'] == 404:
        alternative = one('elevenlabs_api', 'https://api.elevenlabs.io/v1/convai/conversation/get-signed-url')
        alternative['models_probe'] = api
        result['elevenlabs_api'] = alternative
    return result


def check(url, own_ip, args, h, svc):
    result = {'id': hashlib.sha256(url.encode()).hexdigest()[:12],
              'name': '', 'protocol': '', 'status': 'UNKNOWN', 'reason': '', 'rounds': []}
    port = None
    try:
        node = h.engine.parse_node_link(url)
        if node is None:
            result['reason'] = 'unsupported_configuration'
            return result
        result.update(name=str(node.name or ''), protocol=str(node.protocol))
        if not h.safe_public_host(node.host):
            result['reason'] = 'non_public_server_address'
            return result
        port = acquire_port(h)
        # Match the supplied home_network_test.py conversion interfaces.
        config, _ = h.engine.sing_box_full_config(node, '127.0.0.1', port)
        binary = ROOT / 'bin/sing-box.exe'
        if config is None:
            config, _ = h.engine._build_xray_config(node, port)
            binary = ROOT / 'bin/xray.exe'
        if config is None:
            result['reason'] = 'unsupported_core_configuration'
            return result
        with tempfile.TemporaryDirectory(prefix='elevenlabs-node-') as directory:
            path = Path(directory) / 'config.json'
            path.write_text(json.dumps(config), encoding='utf-8')
            proc = subprocess.Popen([str(binary), 'run', '-c' if binary.name == 'xray.exe' else '--config', str(path)],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    creationflags=h.CREATE_HIDDEN)
            try:
                if not h.engine._wait_for_socks5(port, 6) or proc.poll() is not None:
                    result['reason'] = 'core_start_failed'
                    return result
                for i in range(args.rounds):
                    if h.STOP.is_set():
                        raise InterruptedError('Stopped')
                    probe, ip, attempts = h.probe_exit_ip(port, own_ip, args.timeout)
                    row = {'exit_ip': ip or '', 'ip_ok': bool(ip and ip != own_ip and probe.get('http_code') == 200
                                                              and probe.get('curl_exit') == 0), 'services': {}}
                    if row['ip_ok']:
                        # Use the existing explicit SOCKS5h curl client, not Karing's current port.
                        row['services'] = probe_services(port, args.timeout, svc)
                        # Confirm the same egress after both HTTP requests.
                        after_probe, after_ip, _ = h.probe_exit_ip(port, own_ip, args.timeout)
                        row['exit_ip_after'] = after_ip or ''
                        row['ip_ok'] = bool(after_ip == ip and after_probe.get('http_code') == 200
                                            and after_probe.get('curl_exit') == 0 and proc.poll() is None)
                        if not row['ip_ok']:
                            row['reason'] = 'exit_ip_unconfirmed_or_changed'
                    else:
                        row['reason'] = 'direct_ip_or_no_exit_ip'
                    result['rounds'].append(row)
                    if i + 1 < args.rounds and h.STOP.wait(1):
                        raise InterruptedError('Stopped')
                result['status'] = summarize(result['rounds'])
                if result['status'] == 'UNKNOWN':
                    result['reason'] = 'no_conclusive_result'
            finally:
                stop_core(proc)
    except InterruptedError:
        raise
    except Exception as exc:
        # Do not dump exception messages that might include VPN credentials.
        result['status'] = 'UNKNOWN'
        result['reason'] = type(exc).__name__
    finally:
        if port is not None:
            h.NODE_PORTS.put(port)
    return result


def write_results(directory, report, entries):
    results = [r for _, r in entries]
    report['nodes'] = results
    report['counts'] = dict(Counter(r['status'] for r in results))
    def save(name, text, encoding='utf-8'):
        path = directory / name
        tmp = path.with_suffix(path.suffix + '.tmp')
        tmp.write_text(text, encoding=encoding)
        tmp.replace(path)
    save('elevenlabs_report.json', json.dumps(report, ensure_ascii=False, indent=2))
    for name, status in [('working', 'REACHABLE'), ('blocked', 'BLOCKED'), ('unknown', None)]:
        links = [u for u, r in entries if (r['status'] == status if status else r['status'] not in {'REACHABLE', 'BLOCKED'})]
        data = '\n'.join(links)
        save(f'elevenlabs_{name}.txt', data + ('\n' if data else ''))
        if name == 'working':
            save('elevenlabs_subscription.txt', base64.b64encode(data.encode()).decode('ascii'), 'ascii')
    fields = ['id', 'name', 'protocol', 'status', 'exit_ip', 'web', 'api', 'reason']
    def row(r):
        rounds = r['rounds']
        def statuses(key):
            return ' | '.join(t['services'].get(key, {}).get('status', t.get('reason', '-')) for t in rounds)
        return [r['id'], r['name'], r['protocol'], r['status'],
                ' | '.join(t['exit_ip'] or '-' for t in rounds), statuses(SERVICES[0]), statuses(SERVICES[1]), r['reason']]
    rows = [row(r) for r in results]
    def safe(v):
        v = str(v)
        return "'" + v if v.lstrip().startswith(('=', '+', '-', '@')) or v.startswith(('\t', '\r', '\n')) else v
    tmp = directory / 'elevenlabs_report.csv.tmp'
    with tmp.open('w', encoding='utf-8-sig', newline='') as f:
        w = csv.writer(f, delimiter=';')
        w.writerow(fields)
        w.writerows([safe(v) for v in r] for r in rows)
    tmp.replace(directory / 'elevenlabs_report.csv')
    esc = lambda x: html.escape(str(x))
    trs = ''.join('<tr class="'+esc(r[3])+'">'+''.join('<td>'+esc(x)+'</td>' for x in r)+'</tr>' for r in rows)
    save('elevenlabs_report.html', '<!doctype html><html lang="ru"><meta charset="utf-8"><title>ElevenLabs — проверка узлов</title>'
         '<style>body{font:15px system-ui;margin:28px;background:#17191c;color:#eee}table{border-collapse:collapse;width:100%}'
         'td,th{padding:10px;text-align:left;border-bottom:1px solid #444;overflow-wrap:anywhere}th{position:sticky;top:0;background:#26292d}'
         '.REACHABLE td:nth-child(4){color:#76db9b}.BLOCKED td:nth-child(4){color:#ff9999}tr:not(.REACHABLE):not(.BLOCKED) td:nth-child(4){color:#f4cd80}</style>'
         '<h1>ElevenLabs — проверка узлов</h1><p>'+esc(report['counts'])+'</p><p>REACHABLE: веб и API доступны без авторизации; работа аккаунта не проверена. '
         'BLOCKED: явный региональный или юридический отказ. UNKNOWN/MIXED/EXIT_CHANGED: требуется уточнение.</p>'
         '<p>Обработано: '+str(len(rows))+' / '+str(report['total'])+'; завершено: '+esc(report['complete'])+'</p><table><thead><tr>'
         +''.join('<th>'+esc(x)+'</th>' for x in fields)+'</tr></thead><tbody>'+trs+'</tbody></table></html>')


def input_links(paths):
    # Use the project's full subscription decoder, not the plain URI extractor.
    sys.path.insert(0, str(ROOT / 'python'))
    from runtime.parse import _subscription_lines
    from runtime.uritools import NODE_SCHEMES
    links = []
    seen = set()
    files = []
    for value in paths:
        path = Path(value)
        if path.is_dir():
            files.extend(sorted(p for p in path.iterdir() if p.is_file() and p.suffix.lower() in {'.txt', '.b64', '.base64', '.json', '.yaml', '.yml', '.conf', '.list', '.sub'}))
        elif path.is_file():
            files.append(path)
        else:
            raise RuntimeError(f'Не найден файл или папка: {path}')
    if not files:
        raise RuntimeError('В указанной папке нет файлов подписок поддерживаемых форматов.')
    for path in dict.fromkeys(files):
        try:
            raw = path.read_bytes()
            text = raw.decode('utf-16' if raw.startswith((b'\xff\xfe', b'\xfe\xff')) else 'utf-8-sig')
            parsed = [url for url in _subscription_lines(text) if url.lower().startswith(NODE_SCHEMES)]
        except (OSError, UnicodeError) as exc:
            print(f'{path.name}: не удалось прочитать ({type(exc).__name__})', flush=True)
            continue
        print(f'{path.name}: найдено {len(parsed)} ссылок', flush=True)
        for url in parsed:
            if url not in seen:
                seen.add(url)
                links.append(url)
    print(f'Всего уникальных ссылок: {len(links)}', flush=True)
    return links


def run(args):
    import home_network_test as h
    import home_service_check as svc
    import msvcrt
    h.STOP.clear()
    lock_path = ROOT / 'data/home-test.lock'
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open('a+b') as lock:
        if lock_path.stat().st_size == 0:
            lock.write(b'0'); lock.flush()
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            raise RuntimeError('Домашний тест уже работает. Повтори после завершения.') from None
        try:
            # Only reads Karing settings; never adds or changes rules.
            h.ensure_direct_rules()
            for name in ('home-curl.exe', 'sing-box.exe', 'xray.exe'):
                if not (ROOT / 'bin' / name).is_file():
                    raise RuntimeError(f'Не найден bin/{name}')
            urls = input_links(args.input)
            if not urls:
                raise RuntimeError('Во входных файлах не найдено конфигураций.')
            if args.max_nodes:
                urls = urls[:args.max_nodes]
            probe, own_ip, _ = h.probe_exit_ip(None, None, args.timeout)
            if not own_ip or probe.get('http_code') != 200 or probe.get('curl_exit') != 0:
                raise RuntimeError('Не удалось проверить прямой внешний IP.')
            directory = ROOT / 'data/elevenlabs_runs' / datetime.now().strftime('%Y%m%d-%H%M%S-%f')
            directory.mkdir(parents=True, exist_ok=False)
            report = {'started': datetime.now().astimezone().isoformat(), 'total': len(urls), 'complete': False,
                      'rounds': args.rounds, 'workers': args.workers, 'account_tested': False}
            entries = []
            print(f'Узлов: {len(urls)} | потоков: {args.workers} | раундов: {args.rounds}', flush=True)
            print(f'Отчёт: {directory}', flush=True)
            pool = cf.ThreadPoolExecutor(max_workers=args.workers)
            tasks = {}
            try:
                tasks = {pool.submit(check, url, own_ip, args, h, svc): url for url in urls}
                for f in cf.as_completed(tasks):
                    result = f.result()
                    entries.append((tasks[f], result))
                    print(f'[{len(entries)}/{len(urls)}] {result["id"]} {result["status"]} '
                          + ' '.join(t['exit_ip'] for t in result['rounds']), flush=True)
                report['complete'] = True
            finally:
                h.STOP.set()
                for f in tasks:
                    f.cancel()
                pool.shutdown(wait=True, cancel_futures=True)
                # Include results that completed while cancellation was handled.
                recorded = {u for u, _ in entries}
                for f, url in tasks.items():
                    if url not in recorded and f.done() and not f.cancelled() and f.exception() is None:
                        entries.append((url, f.result()))
                report['finished'] = datetime.now().astimezone().isoformat()
                entries.sort(key=lambda pair: (pair[1]['status'] != 'REACHABLE', pair[1]['id']))
                write_results(directory, report, entries)
                print(f'Результаты: {report["counts"]}\n{directory}', flush=True)
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


def self_test():
    def r(web, api, ip='8.8.8.8', ok=True):
        return {'exit_ip': ip, 'ip_ok': ok, 'services': {SERVICES[0]: {'status': web}, SERVICES[1]: {'status': api}}}
    yes = r('LOGIN_REACHABLE', 'AUTH_REQUIRED')
    no = r('REGION_BLOCK', 'AUTH_REQUIRED')
    unknown = r('CHALLENGE', 'AUTH_REQUIRED')
    assert summarize([yes, yes]) == 'REACHABLE'
    assert summarize([no, no]) == 'BLOCKED'
    assert summarize([yes, no]) == 'MIXED'
    assert summarize([unknown]) == 'UNKNOWN'
    assert summarize([r('LOGIN_REACHABLE', 'AUTH_REQUIRED', ok=False)]) == 'UNKNOWN'
    assert summarize([yes, r('WEB_REACHABLE', 'AUTH_REQUIRED', '1.1.1.1')]) == 'EXIT_CHANGED'
    assert summarize([]) == 'UNKNOWN'
    print('7 summary tests passed')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input', nargs='+', help='Local subscription files or directories (non-recursive)')
    p.add_argument('--workers', type=int, default=4)
    p.add_argument('--rounds', type=int, default=2)
    p.add_argument('--timeout', type=int, default=12)
    p.add_argument('--max-nodes', type=int, default=0, help='0 = all')
    p.add_argument('--self-test', action='store_true')
    p.add_argument('--list-only', action='store_true', help='Read and count links only; no network or VPN processes')
    a = p.parse_args()
    if a.self_test:
        self_test(); return 0
    if not a.input or not 1 <= a.workers <= 8 or not 1 <= a.rounds <= 3 or not 5 <= a.timeout <= 25 or a.max_nodes < 0:
        p.error('Provide --input and valid bounds: workers 1..8, rounds 1..3, timeout 5..25, max-nodes >=0')
    try:
        if a.list_only:
            if not input_links(a.input):
                raise RuntimeError('Во входных файлах не найдено конфигураций.')
        else:
            run(a)
    except KeyboardInterrupt:
        print('Остановлено. Частичный отчёт сохранён, если проверка уже началась.', file=sys.stderr)
        return 130
    except (RuntimeError, OSError, ImportError) as exc:
        print(f'Ошибка запуска: {exc}', file=sys.stderr)
        return 1
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
