"""Parse public Telegram posts for the Actions collection step."""
from html import unescape
import ipaddress
import re
from urllib.parse import urlsplit

from fetch_tg_subs import _parse_tg_channel_posts, _strip_html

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
