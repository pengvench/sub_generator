"""Add local subscription sources to the scheduled home checks."""
from concurrent.futures import ThreadPoolExecutor
from html import unescape
import ipaddress
import re
import subprocess
from urllib.parse import urlsplit

from fetch_tg_subs import _parse_tg_channel_posts, _strip_html
from runtime.parse import _subscription_lines

CHANNELS = ("ModulVPN", "Warpbs")
HTTP_LINK = re.compile(r"""https?://[^\s<>"']+""", re.I)
NODE_LINK = re.compile(r"""(?:vless|vmess|trojan|ss|ssr|hysteria2|hy2|tuic)://[^\s<>"']+""", re.I)
SUB_PATH = re.compile(r"/(?:m?sub|subs|subscription|subscribe|auto|exec)(?:/|$)|\.(?:txt|json|ya?ml)$", re.I)


def parse_channel(page):
    sources, nodes = set(), set()
    for post in _parse_tg_channel_posts(page):
        text = _strip_html(post)
        for value in HTTP_LINK.findall(unescape(post)):
            url = value.rstrip(".,);]")
            try:
                target = urlsplit(url)
                host = target.hostname
            except ValueError:
                continue
            if not host or "." not in host or host.endswith((".local", ".localhost", ".internal")):
                continue
            try:
                ipaddress.ip_address(host)
            except ValueError:
                pass
            else:
                continue
            if target.scheme != "https" or target.username or target.password or ":" in target.netloc:
                continue
            if host in {"t.me", "telegram.me", "telegram.org"}:
                continue
            if (SUB_PATH.search(target.path) or host in {"bit.ly", "raw.githubusercontent.com"}
                    or host == "github.com" and "/raw/" in target.path):
                sources.add(url)
        nodes.update(NODE_LINK.findall(text))
        nodes.update(NODE_LINK.findall(unescape(post)))
    return sources, nodes


def collect(directory, root, stop, log):
    source_file = root / "data/home-extra-sources.txt"
    if not source_file.is_file():
        return []
    urls = {line.strip() for line in source_file.read_text(encoding="utf-8-sig").splitlines()
            if line.strip() and not line.lstrip().startswith("#")}
    buckets = {"bs": set(), "chs": set()}

    def download(url, telegram=False):
        if stop.is_set():
            return ""
        command = [str(root / "bin/home-curl.exe"), "--silent", "--fail", "--location",
                   "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "5",
                   "--max-time", "16", "--connect-timeout", "5", "--max-filesize", "8388608",
                   "--user-agent", "Mozilla/5.0" if telegram else "v2rayNG/1.10.8"]
        try:
            result = subprocess.run(command + ["--", url], capture_output=True, timeout=18,
                                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except (OSError, subprocess.TimeoutExpired):
            return ""
        return result.stdout.decode("utf-8-sig", errors="replace") if result.returncode == 0 else ""

    def fetch_subscription(url):
        return url, _subscription_lines(download(url))

    with ThreadPoolExecutor(max_workers=8) as pool:
        pages = pool.map(lambda channel: download(f"https://t.me/s/{channel}", True), CHANNELS)
        for channel, page in zip(CHANNELS, pages):
            subscriptions, nodes = parse_channel(page)
            urls.update(subscriptions)
            buckets["bs"].update(nodes)
            log(f"[extra] {channel}: {len(subscriptions)} subscriptions, {len(nodes)} keys"
                + ("" if page else " (channel unavailable)"))

        unavailable = 0
        for url, nodes in pool.map(fetch_subscription, sorted(urls)):
            unavailable += not nodes
            path = urlsplit(url).path.lower()
            family = "chs" if path.endswith(("/chs.txt", "/white", "/wl.txt", "/whitelist.txt")) else "bs"
            buckets[family].update(nodes)
    if stop.is_set():
        raise InterruptedError("Stopped")

    paths = []
    for family, nodes in buckets.items():
        if nodes:
            path = directory / f"extra_{family}.txt"
            path.write_text("\n".join(sorted(nodes)) + "\n", encoding="utf-8")
            paths.append(path)
    log(f"[extra] {len(urls)} subscription sources, {unavailable} without usable nodes; "
        f"BS {len(buckets['bs'])}, ChS {len(buckets['chs'])}")
    return paths
