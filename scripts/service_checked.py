#!/usr/bin/env python3
"""Four-service availability audit of existing sub_generator subscriptions (Windows).
Uses existing home_network_test and home_service_check. No system routing changes,
Git publication, account login, or speed tests. Local Base64 output for Karing.
"""
from __future__ import annotations
import argparse
import base64
import concurrent.futures as cf
import csv
import hashlib
import html
import ipaddress
import os
import re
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
SERVICES = ('elevenlabs_web', 'elevenlabs_api', 'gemini', 'chatgpt', 'telegram')
WEB_OK = {'LOGIN_REACHABLE', 'WEB_REACHABLE'}
API_OK = {'AUTH_REQUIRED', 'API_REACHABLE'}
BLOCK = {'REGION_BLOCK', 'LEGAL_BLOCK', 'ANTI_BOT', 'IP_MISMATCH', 'CHALLENGE', 'RATE_LIMIT'}
DEFAULT_INPUT = r'N:\tetta prod\Подписки VPN'
DEFAULT_OUTPUT = DEFAULT_INPUT + r'\service_checked.txt'


def round_passes(row):
    statuses = {k: row.get('services', {}).get(k, {}).get('status') for k in SERVICES}
    return (bool(row.get('ip_ok')) and statuses['elevenlabs_web'] in WEB_OK
            and statuses['elevenlabs_api'] in API_OK and statuses['gemini'] in WEB_OK
            and statuses['chatgpt'] in WEB_OK and statuses['telegram'] == 'MTPROTO_MEDIA_OK')


def summarize(observations):
    if not observations:
        return 'UNKNOWN'
    passed = [round_passes(r) for r in observations]
    blocked = [bool({v.get('status') for v in r.get('services', {}).values()} & BLOCK)
               for r in observations]
    if all(passed):
        return 'REACHABLE' if len({r['exit_ip'] for r in observations}) == 1 else 'EXIT_CHANGED'
    if all(blocked):
        return 'BLOCKED'
    if any(passed) or any(blocked):
        return 'MIXED'
    return 'UNKNOWN'


def domain_is(host, domain):
    return host == domain or host.endswith('.' + domain)


def classify_web(name, r, svc):
    urls = [*r.get('redirects', []), r['url']]
    body = r.get('body', '')
    parser = svc.Visible()
    if 'html' in r.get('content_type', '').lower() or body.lstrip().startswith('<'):
        try:
            parser.feed(body)
            text = ' '.join(parser.parts)
        except Exception:
            text = ''
    else:
        text = body
    text = re.sub(r'\s+', ' ', html.unescape(text).casefold())
    if name == 'gemini':
        # Google can return a challenge with HTTP 200, 403, or 429.
        for url in urls:
            dest = urlsplit(url)
            if domain_is(dest.hostname or '', 'google.com') and (
                    dest.path.lower().startswith('/sorry') or dest.hostname == 'sorry.google.com'):
                return 'ANTI_BOT', 'Google /sorry/ challenge'
            if dest.hostname == 'support.google.com' and dest.path.startswith('/gemini/'):
                return 'UNKNOWN', 'Gemini redirected to help instead of app'
        ipmatch = re.search(r'(?:ip(?:-адрес| address)?)[ :]+([0-9a-f:.]+)\s*(?:≠|!=)\s*([0-9a-f:.]+)', text)
        if ipmatch:
            try:
                if ipaddress.ip_address(ipmatch[1]) != ipaddress.ip_address(ipmatch[2]):
                    return 'IP_MISMATCH', 'Google reported differing IP addresses'
            except ValueError:
                pass
        if any(p in text for p in ('unusual traffic', 'подозрительный трафик', 'необычный трафик',
                                    'automated queries', 'автоматические запросы')):
            return 'ANTI_BOT', 'Google unusual traffic warning'
    if name != 'elevenlabs_api':
        if any(p in text for p in ('verify you are human', 'checking your browser', 'just a moment',
                                    'enable javascript and cookies to continue', 'подтвердите, что вы человек',
                                    'проверка браузера', 'complete the captcha', 'введите символы с картинки')):
            return 'CHALLENGE', 'Human verification / browser challenge'
        # Cloudflare interstitials (do not match generic reCAPTCHA scripts on login pages).
        if ('cf-chl-' in body.lower() or '/cdn-cgi/challenge-platform/' in body.lower()) and (
                r['code'] in (403, 429, 503) or len(text) < 1500):
            return 'CHALLENGE', 'Cloudflare challenge'
    status, reason = svc.classify(name, r)
    host = urlsplit(r['url']).hostname or ''
    if r.get('error') and status in WEB_OK | API_OK:
        return 'UNKNOWN', 'Incomplete HTTP response'
    if name in ('gemini', 'chatgpt', 'elevenlabs_web') and status in WEB_OK:
        allowed = {'gemini': ('gemini.google.com', 'accounts.google.com'),
                   'chatgpt': ('chatgpt.com', 'auth.openai.com', 'auth0.openai.com'),
                   'elevenlabs_web': ('elevenlabs.io',)}[name]
        if not any(domain_is(host, d) for d in allowed) or 'html' not in r.get('content_type','').lower():
            return 'UNKNOWN', 'Unexpected web response origin or content type'
        if host in ('auth.openai.com', 'auth0.openai.com', 'accounts.google.com'):
            return 'LOGIN_REACHABLE', 'Authentication page reached; account not tested'
    return status, reason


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


def probe_services(port, timeout, svc, h):
    curl = str(ROOT / 'bin/home-curl.exe')
    result = {}
    def one(name, url):
        r = svc.fetch(url, port, curl, timeout)
        status, reason = classify_web(name, r, svc)
        if name == 'elevenlabs_api' and status in API_OK:
            if (urlsplit(r['url']).hostname != 'api.elevenlabs.io'
                    or 'json' not in r.get('content_type', '').lower()):
                status, reason = 'UNKNOWN', 'Unexpected API response origin or content type'
        return {'status': status, 'reason': reason, 'http': r['code'],
                'latency_ms': r.get('ttfb_ms'),
                'final_url': svc.clean_url(r['url']),
                'redirects': [svc.clean_url(u) for u in r['redirects']]}
    for name in SERVICES[:-1]:
        if h.STOP.is_set():
            raise InterruptedError('Stopped')
        result[name] = one(name, svc.PROBES[name])
    api = result['elevenlabs_api']
    if api['status'] == 'UNKNOWN' and api['http'] == 404:
        alternative = one('elevenlabs_api', 'https://api.elevenlabs.io/v1/convai/conversation/get-signed-url')
        alternative['models_probe'] = api
        result['elevenlabs_api'] = alternative
    from checkers.telegram_pro import _socks_mtproto_auth, TELEGRAM_MT_PROTO_DCS
    if h.STOP.is_set():
        raise InterruptedError('Stopped')
    telegram_api = h.telegram_api_probe(port, timeout)
    if not telegram_api['passed']:
        result['telegram'] = {'status': 'API_UNCONFIRMED', 'api': telegram_api,
                              'reason': 'Telegram Bot API unreachable', 'voice_calls_tested': False}
        return result
    auth = any(_socks_mtproto_auth('127.0.0.1', port, host, target_port, timeout)
               for host, target_port in TELEGRAM_MT_PROTO_DCS[:2])
    media = h.telegram_media_probe(port, timeout) if auth else {'passed': False, 'reason': 'mtproto_not_confirmed'}
    status = 'MTPROTO_MEDIA_OK' if auth and media.get('passed') else ('MEDIA_UNCONFIRMED' if auth else 'MTPROTO_UNCONFIRMED')
    result['telegram'] = {'status': status, 'reason': media.get('reason', ''),
                          'latency_ms': telegram_api.get('latency_ms'),
                          'api': telegram_api, 'mtproto': auth, 'media': media, 'voice_calls_tested': False}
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
        with tempfile.TemporaryDirectory(prefix='service-node-') as directory:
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
                        row['services'] = probe_services(port, args.timeout, svc, h)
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
                if result['status'] != 'REACHABLE':
                    result['reason'] = 'not_all_four_services_confirmed'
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
    save('service_report.json', json.dumps(report, ensure_ascii=False, indent=2))
    for name, status in [('working', 'REACHABLE'), ('blocked', 'BLOCKED'), ('unknown', None)]:
        links = [u for u, r in entries if (r['status'] == status if status else r['status'] not in {'REACHABLE', 'BLOCKED'})]
        data = '\n'.join(links)
        save(f'service_{name}.txt', data + ('\n' if data else ''))
        if name == 'working':
            qualified = [u for u, r in entries
                         if r['status'] == 'REACHABLE' and r.get('publish_eligible', True)]
            checked = '\n'.join(qualified)
            save('service_checked.txt', base64.b64encode(checked.encode()).decode('ascii'), 'ascii')
    fields = ['id', 'name', 'protocol', 'status', 'quality_score', 'median_latency_ms',
              'publish_eligible', 'quality_gate', 'exit_ip', *SERVICES, 'reason']
    def row(r):
        rounds = r['rounds']
        def statuses(key):
            return ' | '.join(t['services'].get(key, {}).get('status', t.get('reason', '-')) for t in rounds)
        return [r['id'], r['name'], r['protocol'], r['status'], r.get('quality_score', ''),
                r.get('median_latency_ms', ''), r.get('publish_eligible', ''), r.get('quality_gate', ''),
                ' | '.join(t['exit_ip'] or '-' for t in rounds), *[statuses(k) for k in SERVICES], r['reason']]
    rows = [row(r) for r in results]
    def safe(v):
        v = str(v)
        return "'" + v if v.lstrip().startswith(('=', '+', '-', '@')) or v.startswith(('\t', '\r', '\n')) else v
    tmp = directory / 'service_report.csv.tmp'
    with tmp.open('w', encoding='utf-8-sig', newline='') as f:
        w = csv.writer(f, delimiter=';')
        w.writerow(fields)
        w.writerows([safe(v) for v in r] for r in rows)
    tmp.replace(directory / 'service_report.csv')
    esc = lambda x: html.escape(str(x))
    trs = ''.join('<tr class="'+esc(r[3])+'">'+''.join('<td>'+esc(x)+'</td>' for x in r)+'</tr>' for r in rows)
    save('service_report.html', '<!doctype html><html lang="ru"><meta charset="utf-8"><title>Service Checked — проверка узлов</title>'
         '<style>body{font:15px system-ui;margin:28px;background:#17191c;color:#eee}table{border-collapse:collapse;width:100%}'
         'td,th{padding:10px;text-align:left;border-bottom:1px solid #444;overflow-wrap:anywhere}th{position:sticky;top:0;background:#26292d}'
         '.REACHABLE td:nth-child(4){color:#76db9b}.BLOCKED td:nth-child(4){color:#ff9999}tr:not(.REACHABLE):not(.BLOCKED) td:nth-child(4){color:#f4cd80}</style>'
         '<h1>Service Checked — проверка узлов</h1><p>'+esc(report['counts'])+'</p><p>REACHABLE: все четыре сервиса прошли все раунды; вход в аккаунт, генерация и звонки не проверены. '
         'BLOCKED: зафиксировано ограничение или антибот-защита в каждом раунде. UNKNOWN/MIXED/EXIT_CHANGED: требуется уточнение. '
         'publish_eligible=false у REACHABLE означает, что узел уже падал в предыдущей проверке и ждёт повторного подтверждения.</p>'
         '<p>Обработано: '+str(len(rows))+' / '+str(report['total'])+'; завершено: '+esc(report['complete'])+'</p><table><thead><tr>'
         +''.join('<th>'+esc(x)+'</th>' for x in fields)+'</tr></thead><tbody>'+trs+'</tbody></table></html>')


def input_links(paths, output=None):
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
        if path.name.casefold() == 'service_checked.txt' or (output and path.resolve() == Path(output).resolve()):
            continue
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
            urls = input_links(args.input, args.output)
            if not urls:
                raise RuntimeError('Во входных файлах не найдено конфигураций.')
            if args.max_nodes:
                urls = urls[:args.max_nodes]
            probe, own_ip, _ = h.probe_exit_ip(None, None, args.timeout)
            if not own_ip or probe.get('http_code') != 200 or probe.get('curl_exit') != 0:
                raise RuntimeError('Не удалось проверить прямой внешний IP.')
            directory = ROOT / 'data/service_runs' / datetime.now().strftime('%Y%m%d-%H%M%S-%f')
            directory.mkdir(parents=True, exist_ok=False)
            report = {'started': datetime.now().astimezone().isoformat(), 'total': len(urls), 'complete': False,
                      'rounds': args.rounds, 'workers': args.workers, 'account_tested': False}
            entries = []
            state_path = directory.parent / 'latest_status.json'
            def state(status, **extra):
                atomic_text(state_path, json.dumps({'status': status, 'total': len(urls), 'processed': len(entries), 'counts': dict(Counter(r['status'] for _,r in entries)), 'run': directory.name, **extra}, ensure_ascii=False))
            state('RUNNING')
            print(f'Узлов: {len(urls)} | потоков: {args.workers} | раундов: {args.rounds}', flush=True)
            print(f'Отчёт: {directory}', flush=True)
            pool = cf.ThreadPoolExecutor(max_workers=args.workers)
            tasks = {}
            try:
                tasks = {pool.submit(check, url, own_ip, args, h, svc): url for url in urls}
                for f in cf.as_completed(tasks):
                    result = f.result()
                    entries.append((tasks[f], result))
                    state('RUNNING')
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
                if report['complete'] and not args.max_nodes and entries:
                    from node_quality import apply_checked_quality, quality_sort_key
                    apply_checked_quality(entries, history_path=directory.parent.parent / 'node_quality_history.json',
                                          reports_root=directory.parent, run=directory.name)
                    entries.sort(key=quality_sort_key)
                write_results(directory, report, entries)
                checked = [u for u,r in entries
                           if r['status'] == 'REACHABLE' and r.get('publish_eligible', True)]
                published = False
                if report['complete'] and not args.max_nodes and checked:
                    target = Path(args.output)
                    if not target.parent.is_dir():
                        state('OUTPUT_ERROR', published=False, reason='output_directory_missing')
                        raise RuntimeError('Папка выдачи не найдена; результаты остались в отчёте.')
                    try:
                        atomic_text(target, base64.b64encode('\n'.join(checked).encode()).decode('ascii'))
                    except OSError:
                        state('OUTPUT_ERROR', published=False, reason='output_write_failed')
                        raise
                    published = True
                state('COMPLETE' if report['complete'] else 'INCOMPLETE', published=published,
                      reason='' if published else ('sample_run' if args.max_nodes else 'no_qualified_nodes_or_incomplete'))
                print('service_checked: ' + ('обновлён' if published else 'не обновлён (предыдущий список сохранён)'), flush=True)
                print(f'Результаты: {report["counts"]}\n{directory}', flush=True)
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


def atomic_text(path, text):
    path = Path(path)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                         prefix='.'+path.name+'.', suffix='.tmp', delete=False) as f:
            temp = Path(f.name)
            f.write(text)
        os.replace(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def self_test():
    import home_service_check as svc
    def response(name, text, code=200, url=None, redirects=(), ctype='text/html'):
        return classify_web(name, {'code': code, 'url': url or svc.PROBES[name], 'body': text,
                            'content_type': ctype, 'redirects': list(redirects), 'error': ''}, svc)[0]
    cases = [
        ('gemini', '<p>Мы зарегистрировали подозрительный трафик, исходящий из вашей сети.</p>', 'ANTI_BOT'),
        ('gemini', '<p>Our systems have detected unusual traffic from your computer network.</p>', 'ANTI_BOT'),
        ('gemini', '<p>IP-адрес: 78.139.222.79 ≠ 216.219.92.98</p>', 'IP_MISMATCH'),
        ('gemini', '<p>Gemini is not available in your region</p>', 'REGION_BLOCK'),
        ('gemini', '<h1>Gemini</h1>', 'WEB_REACHABLE'),
        ('chatgpt', '<title>Just a moment...</title>', 'CHALLENGE'),
        ('chatgpt', '<h1>ChatGPT</h1>', 'WEB_REACHABLE'),
        ('elevenlabs_web', '<h1>Sign in</h1>', 'LOGIN_REACHABLE'),
    ]
    for name, body, expected in cases:
        assert response(name, body) == expected, (name, expected)
    assert response('gemini', '', 200, 'https://www.google.com/sorry/index') == 'ANTI_BOT'
    assert response('gemini', '', 429) == 'RATE_LIMIT'
    assert response('gemini', '<h1>Sign in</h1>', 200, 'https://accounts.google.com/signin') == 'LOGIN_REACHABLE'
    assert response('gemini', '<h1>Sign in</h1>', 200, 'https://example.com/login') == 'UNKNOWN'
    assert response('chatgpt', '<title>ChatGPT</title>', 200, redirects=['https://chatgpt.com/']) == 'WEB_REACHABLE'
    assert response('elevenlabs_api', '{}', 401, ctype='application/json') == 'AUTH_REQUIRED'
    def r(ip='8.8.8.8', ok=True, **changes):
        vals = dict(zip(SERVICES, ('LOGIN_REACHABLE','AUTH_REQUIRED','WEB_REACHABLE','WEB_REACHABLE','MTPROTO_MEDIA_OK')))
        vals.update(changes)
        return {'exit_ip': ip, 'ip_ok': ok, 'services': {k: {'status': v} for k,v in vals.items()}}
    yes = r()
    assert summarize([yes, yes]) == 'REACHABLE'
    assert summarize([yes, r(gemini='ANTI_BOT')]) == 'MIXED'
    assert summarize([r(gemini='IP_MISMATCH'), r(gemini='ANTI_BOT')]) == 'BLOCKED'
    assert summarize([r(telegram='MEDIA_UNCONFIRMED')]) == 'UNKNOWN'
    assert summarize([r(telegram='API_UNCONFIRMED')]) == 'UNKNOWN'
    assert summarize([r(chatgpt='CHALLENGE')]) == 'BLOCKED'
    assert summarize([r(ok=False)]) == 'UNKNOWN'
    assert summarize([yes, r(ip='1.1.1.1')]) == 'EXIT_CHANGED'
    assert summarize([]) == 'UNKNOWN'
    with tempfile.TemporaryDirectory() as d:
        dest = Path(d) / 'service_checked.txt'
        atomic_text(dest, 'old'); atomic_text(dest, 'new')
        assert dest.read_text() == 'new'
        row = {'id':'a','name':'test','protocol':'vless','status':'REACHABLE','reason':'','rounds':[yes]}
        write_results(Path(d), {'total':1,'complete':True}, [('mock',row)])
        assert base64.b64decode(dest.read_text()).decode() == 'mock'
        assert 'telegram' in (Path(d)/'service_report.csv').read_text(encoding='utf-8-sig')
    print('Service checks passed (offline).')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input', nargs='+', default=[DEFAULT_INPUT], help='Local subscription files or directories (non-recursive)')
    p.add_argument('--output', default=DEFAULT_OUTPUT, help='Stable Base64 file; updated only on completed full run with passing nodes')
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
            if not input_links(a.input, a.output):
                raise RuntimeError('Во входных файлах не найдено конфигураций.')
        else:
            target = Path(a.output).resolve()
            if target.name.casefold() != 'service_checked.txt':
                raise RuntimeError('Имя итогового файла должно быть service_checked.txt.')
            if any(Path(p).is_file() and Path(p).resolve() == target for p in a.input):
                raise RuntimeError('Выходной файл не может быть входным.')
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
