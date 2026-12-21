#!/usr/bin/env python3
"""Unauthenticated service diagnostics through an already-running local SOCKS5.
Python 3.10+, curl with SOCKS support. No external Python packages.
Does not start/stop VPN cores, modify system routing, or use account credentials.
"""
import argparse
import csv
import hashlib
import html
from html.parser import HTMLParser
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from urllib.parse import urlsplit, urljoin

PROBES = {
    'elevenlabs_web': 'https://elevenlabs.io/app/sign-in',
    'elevenlabs_api': 'https://api.elevenlabs.io/v1/models',
    'gemini': 'https://gemini.google.com/app',
    'ai_studio': 'https://aistudio.google.com/',
    'chatgpt': 'https://chatgpt.com/',
    'claude': 'https://claude.ai/login',
    'grok': 'https://grok.com/',
    'perplexity': 'https://www.perplexity.ai/',
    'youtube': 'https://www.youtube.com/',
    'telegram': 'https://web.telegram.org/',
}
DEFAULT = ('elevenlabs_web', 'elevenlabs_api', 'gemini', 'ai_studio')
GEO = (
    "isn't currently supported in your country", 'is not currently supported in your country',
    'not available in your country', 'not available in your region',
    'not currently available in your region', 'not supported in your region',
    'not supported in your country', 'not available in your location',
    'not available in your geographical region', 'user location is not supported',
    'unsupported_country_region_territory', 'country_not_supported', 'region_not_supported',
    'недоступен в вашей стране', 'недоступно в вашей стране', 'недоступен в вашем регионе',
    'недоступно в вашем регионе', 'не поддерживается в вашей стране',
)

class Visible(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hidden = 0
        self.parts = []
    def handle_starttag(self, tag, attrs):
        if tag in ('script', 'style', 'template', 'noscript'):
            self.hidden += 1
    def handle_endtag(self, tag):
        if tag in ('script', 'style', 'template', 'noscript'):
            self.hidden = max(0, self.hidden - 1)
    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)

def clean_url(url):
    p = urlsplit(url)
    return f'{p.scheme}://{p.hostname or ""}{p.path}' if p.hostname else p.path

def proxy_for(port):
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError('SOCKS port must be an integer from 1 to 65535')
    return f'socks5h://127.0.0.1:{port}'

def fetch(url, port, curl='curl.exe', timeout=12):
    proxy = proxy_for(port)
    with tempfile.TemporaryDirectory(prefix='service-check-') as tmp:
        body = Path(tmp) / 'body'
        headers = Path(tmp) / 'headers'
        cmd = [str(curl), '-q', '--silent', '--show-error', '--location',
               '--max-redirs', '5', '--proto', '=https', '--proto-redir', '=https',
               '--proxy', proxy, '--noproxy', '', '--connect-timeout', str(min(5, timeout)),
               '--max-time', str(timeout), '--max-filesize', '4000000', '--compressed',
               '--header', 'Accept-Language: en-US,en;q=0.9',
               '--dump-header', str(headers), '--output', str(body),
               '--write-out', '%{http_code}\n%{url_effective}\n%{content_type}\n%{time_starttransfer}', url]
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=timeout+3,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        except (OSError, subprocess.TimeoutExpired) as e:
            return {'code': 0, 'url': url, 'content_type': '', 'body': '', 'redirects': [],
                    'error': type(e).__name__}
        meta = r.stdout.decode('utf-8', 'replace').splitlines()
        code = int(meta[0]) if meta and meta[0].isdigit() else 0
        final = meta[1] if len(meta) > 1 else url
        ctype = meta[2] if len(meta) > 2 else ''
        try:
            ttfb_ms = round(float(meta[3]) * 1000, 1) if len(meta) > 3 else None
        except ValueError:
            ttfb_ms = None
        chain = []
        current = url
        if headers.exists():
            for line in headers.read_text(encoding='iso-8859-1').splitlines():
                if line.lower().startswith('location:'):
                    current = urljoin(current, line.split(':', 1)[1].strip())
                    chain.append(current)
        raw = body.read_bytes()[:4000000].decode('utf-8', 'replace') if body.exists() else ''
        return {'code': code, 'url': final, 'content_type': ctype, 'body': raw,
                'redirects': chain, 'ttfb_ms': ttfb_ms,
                'error': f'curl exit {r.returncode}' if r.returncode else ''}

def classify(name, response):
    code, url = response['code'], response['url']
    path = urlsplit(url).path.lower()
    host = urlsplit(url).hostname or ''
    body = response.get('body', '')
    if 'html' in response.get('content_type', '').lower() or body.lstrip().startswith('<'):
        parser = Visible()
        try:
            parser.feed(body)
            body = ' '.join(parser.parts)
        except Exception:
            body = ''
    text = re.sub(r'\s+', ' ', html.unescape(body).lower().replace('’', "'"))
    for dest in [*response.get('redirects', []), url]:
        p = urlsplit(dest)
        h, route = p.hostname or '', p.path.lower()
        if name.startswith('elevenlabs') and (h == 'elevenlabs.io' or h.endswith('.elevenlabs.io')) and (
                '22497891312401' in route or 'do-you-restrict-access-to-the-service' in route):
            return 'REGION_BLOCK', 'ElevenLabs regional restriction help redirect'
        if name == 'ai_studio' and h == 'ai.google.dev' and '/docs/available-region' in route:
            return 'REGION_OR_ELIGIBILITY', 'AI Studio available-regions redirect (region/age/account)'
    if code == 451:
        return 'LEGAL_BLOCK', 'HTTP 451'
    # A normal page may contain regional FAQ text. Only match explicit denial on
    # short HTML/error pages or on API/error responses; never scan scripts.
    if len(text) < 30000 or code >= 400 or name == 'elevenlabs_api':
        for phrase in GEO:
            if phrase in text:
                return 'REGION_BLOCK', phrase
    if code == 429:
        return 'RATE_LIMIT', 'HTTP 429'
    if code in (403, 503) and any(x in text for x in ('just a moment', 'verify you are human', 'checking your browser', 'captcha', 'security verification')):
        return 'CHALLENGE', f'HTTP {code}: possible anti-bot challenge'
    if response.get('error'):
        return ('NETWORK_ERROR' if not code else 'UNKNOWN'), response['error']
    if code == 403:
        return 'DENIED_UNKNOWN', 'HTTP 403 without a clear regional reason'
    if code == 401:
        return 'AUTH_REQUIRED', 'HTTP 401; authenticated use not tested'
    if code >= 500:
        return 'SERVER_ERROR', f'HTTP {code}'
    if name == 'elevenlabs_api' and 200 <= code < 300:
        try:
            data = json.loads(response['body'])
            if isinstance(data, list):
                return 'API_REACHABLE', 'Models list returned; generation not tested'
        except (ValueError, TypeError):
            pass
        return 'UNKNOWN', 'API returned an unexpected response'
    if 200 <= code < 300:
        if host == 'accounts.google.com' or any(x in path for x in ('/sign-in', '/signin', '/login', '/auth/login', '/sign_in', '/sign-up')):
            return 'LOGIN_REACHABLE', 'Login page reached; account not tested'
        expected = urlsplit(PROBES[name]).hostname or ''
        domain = expected.removeprefix('www.')
        if host == expected or host == domain or host.endswith('.' + domain):
            return 'WEB_REACHABLE', 'HTTP page reached; JS and authenticated access not tested'
        return 'UNKNOWN', 'Unexpected destination'
    return 'UNKNOWN', f'HTTP {code}'

def check_node(node_id, socks_port, *, curl='curl.exe', services=DEFAULT, exit_ip=None, timeout=12):
    """Call after existing VPN checker has established a per-node SOCKS proxy.
    node_id: non-secret display ID or hash, not a VPN URI. Return report dict.
    Run sequentially per node. Caller controls total worker concurrency.
    """
    proxy_for(socks_port)
    if exit_ip is None:
        ip_response = fetch('https://api.ipify.org/', socks_port, curl, timeout)
        if ip_response['code'] == 200 and not ip_response['error']:
            try:
                exit_ip = str(ipaddress.ip_address(ip_response['body'].strip()))
            except ValueError:
                pass
    elif exit_ip:
        exit_ip = str(ipaddress.ip_address(exit_ip))
    result = {'time_utc': datetime.now(timezone.utc).isoformat(), 'node_id': node_id,
              'exit_ip': exit_ip or '', 'services': {}}
    for name in services:
        r = fetch(PROBES[name], socks_port, curl, timeout)
        status, reason = classify(name, r)
        result['services'][name] = {'status': status, 'reason': reason, 'http': r['code'],
                                     'final_url': clean_url(r['url']),
                                     'redirects': [clean_url(u) for u in r['redirects']]}
    return result

def write_reports(reports, out):
    """Write a matrix and detailed JSON. Call once in the parent after workers finish."""
    reports = list(reports)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    names = list(dict.fromkeys(n for r in reports for n in r['services']))
    fields = ['time_utc', 'node_id', 'exit_ip', *names]
    def safe_cell(v):
        return "'" + v if isinstance(v, str) and v.startswith(('=', '+', '-', '@', '\t', '\r')) else v
    with (out / 'service_check.csv').open('w', newline='', encoding='utf-8-sig') as f:
        writer = csv.DictWriter(f, fieldnames=fields, delimiter=';')
        writer.writeheader()
        for r in reports:
            row = {k: r[k] for k in fields[:3]}
            row.update({n: v['status'] for n, v in r['services'].items()})
            writer.writerow({k: safe_cell(v) for k, v in row.items()})
    (out / 'service_check.json').write_text(json.dumps(reports, ensure_ascii=False, indent=2), encoding='utf-8')

def node_hash(config_uri):
    return hashlib.sha256(config_uri.encode('utf-8')).hexdigest()[:16]

def self_test():
    def sample(name, code, url, body='', ctype='text/html', redirects=(), error=''):
        return classify(name, dict(code=code, url=url, body=body, content_type=ctype, redirects=redirects, error=error))[0]
    cases = [
        ('elevenlabs_web', 200, 'https://help.elevenlabs.io/hc/en-us/articles/22497891312401-test', '', 'text/html', (), '', 'REGION_BLOCK'),
        ('gemini', 200, 'https://gemini.google.com/', '<h1>Gemini isn’t currently supported in your country</h1>', 'text/html', (), '', 'REGION_BLOCK'),
        ('gemini', 200, 'https://gemini.google.com/app', '<script>"not available in your country"</script><h1>Gemini</h1>', 'text/html', (), '', 'WEB_REACHABLE'),
        ('gemini', 200, 'https://accounts.google.com/signin', '', 'text/html', (), '', 'LOGIN_REACHABLE'),
        ('ai_studio', 200, 'https://ai.google.dev/gemini-api/docs/available-regions', '', 'text/html', (), '', 'REGION_OR_ELIGIBILITY'),
        ('elevenlabs_api', 401, PROBES['elevenlabs_api'], '{}', 'application/json', (), '', 'AUTH_REQUIRED'),
        ('elevenlabs_api', 200, PROBES['elevenlabs_api'], '[]', 'application/json', (), '', 'API_REACHABLE'),
        ('elevenlabs_api', 404, PROBES['elevenlabs_api'], '{}', 'application/json', (), '', 'UNKNOWN'),
        ('gemini', 403, PROBES['gemini'], '', 'text/html', (), '', 'DENIED_UNKNOWN'),
        ('chatgpt', 403, PROBES['chatgpt'], '<title>Just a moment</title>', 'text/html', (), '', 'CHALLENGE'),
        ('gemini', 429, PROBES['gemini'], '', 'text/html', (), '', 'RATE_LIMIT'),
        ('gemini', 0, PROBES['gemini'], '', '', (), 'curl exit 28', 'NETWORK_ERROR'),
        ('gemini', 200, 'https://example.com/', '', 'text/html', (), '', 'UNKNOWN'),
    ]
    for case in cases:
        assert sample(*case[:-1]) == case[-1], case
    print(f'{len(cases)} classification tests passed')

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--port', type=int, help='existing local SOCKS5 listener port')
    p.add_argument('--node', default='manual-test', help='non-secret node label/hash')
    p.add_argument('--curl', default='curl.exe')
    p.add_argument('--services', nargs='+', choices=PROBES, default=DEFAULT)
    p.add_argument('--all', action='store_true', help='test every defined service')
    p.add_argument('--out', default='service_reports')
    p.add_argument('--timeout', type=int, default=12)
    p.add_argument('--self-test', action='store_true')
    a = p.parse_args()
    if a.self_test:
        self_test()
        return
    if not a.port or a.timeout < 1:
        p.error('--port and a positive --timeout are required')
    report = check_node(a.node, a.port, curl=a.curl, services=tuple(PROBES) if a.all else a.services, timeout=a.timeout)
    write_reports([report], a.out)
    print(json.dumps(report, ensure_ascii=True, indent=2))

if __name__ == '__main__':
    main()
