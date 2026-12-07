"""Merge public Telegram posts into the runner's input for refresh_subs.py."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))

from fetch_tg_subs import _fetch_html
from home_extra_sources import CHANNELS, parse_channel
from runtime.parse import parse_node_link


def merge(existing, output):
    entries = {}
    if existing.is_file():
        entries.update(dict.fromkeys(existing.read_text(encoding="utf-8").splitlines()))
    with ThreadPoolExecutor(max_workers=len(CHANNELS)) as pool:
        pages = pool.map(lambda name: _fetch_html(f"https://t.me/s/{name}", timeout=20), CHANNELS)
        for name, page in zip(CHANNELS, pages):
            subscriptions, keys = parse_channel(page)
            keys = {key for key in keys if parse_node_link(key) is not None}
            entries.update(dict.fromkeys(sorted(subscriptions | keys)))
            print(f"[tg] {name}: {len(subscriptions)} subscriptions, {len(keys)} keys")
    output.write_text("\n".join(entries) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("existing", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    merge(args.existing, args.output)
