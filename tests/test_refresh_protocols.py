import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import refresh_subs as refresh
import geo_stage
from singbox_convert import sing_box_full_config
from subgen.geo import set_node_name


class RefreshProtocolsTests(unittest.TestCase):
    def test_ss_and_udp_hysteria2_reach_alive_stage_with_unknown_geo(self):
        links = [
            "vless://00000000-0000-4000-8000-000000000001@example.com:443?security=tls",
            "ss://aes-128-gcm:sample@example.com:443",
            "hy2://sample@udp.example.com:443",
            "hysteria2://another@udp.example.com:443",
            "hy2://sample@127.0.0.1:443",
            "trojan://sample@example.com:443",
        ]

        def no_geo(nodes, **kwargs):
            for node in nodes:
                set_node_name(node, "🌐 peppo")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources = root / "sources.txt"
            sources.write_text("\n".join(links), encoding="utf-8")
            pool = root / "preload.txt"
            with contextlib.redirect_stdout(io.StringIO()):
                with patch.object(refresh, "_tcp_ping_endpoint", return_value=(True, .1, "")) as tcp:
                    self.assertEqual(refresh.main([
                        "--sources-file", str(sources), "--output", str(pool),
                        "--report", str(root / "report.json"), "--no-saved-subs",
                        "--known-good", str(root / "known_good.txt"),
                        "--known-good-mode", "none", "--with-ping",
                        "--protocols", "vless", "shadowsocks", "hysteria2",
                    ]), 0)
                    tcp.assert_called_once()
                    self.assertEqual(tcp.call_args.args[:2], ("example.com", 443))
                with patch.object(geo_stage.rs, "_geo_rename_nodes", side_effect=no_geo):
                    self.assertEqual(geo_stage.main(["--pool", str(pool), "--keep-unknown"]), 0)
            _, nodes = geo_stage.read_pool(pool)
            self.assertCountEqual([node.protocol for node in nodes],
                                  ["vless", "shadowsocks", "hysteria2", "hysteria2"])
            for node in nodes:
                self.assertEqual(node.name, "🌐 peppo")
                config, reason = sing_box_full_config(node, "127.0.0.1", 10808)
                self.assertIsNotNone(config, reason)
