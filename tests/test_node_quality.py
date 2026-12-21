"""Quality ranking and repeat-failure gating for published node lists."""
from pathlib import Path
import json
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))

import node_quality


def checked_row(identity, status='REACHABLE'):
    statuses = {'elevenlabs_web': 'WEB_REACHABLE', 'elevenlabs_api': 'AUTH_REQUIRED',
                'gemini': 'WEB_REACHABLE', 'chatgpt': 'WEB_REACHABLE',
                'telegram': 'MTPROTO_MEDIA_OK'}
    latencies = {'elevenlabs_web': 100, 'elevenlabs_api': 200, 'gemini': 300,
                 'chatgpt': 400, 'telegram': 500}
    return {'id': identity, 'name': 'node', 'protocol': 'vless', 'status': status,
            'rounds': [{'services': {name: {'status': value, 'latency_ms': latencies[name]}
                                     for name, value in statuses.items()}}]}


class NodeQualityTests(unittest.TestCase):
    def test_bunker_latency_scale_and_median(self):
        expected = {80: 40, 150: 35, 250: 30, 400: 22, 600: 15, 601: 8, None: 0}
        for value, points in expected.items():
            self.assertEqual(node_quality.latency_points(value), points)
        scored = node_quality.score_checked_result(checked_row('a'))
        self.assertEqual(scored['service_points'], 60)
        self.assertEqual(scored['median_latency_ms'], 300.0)
        self.assertEqual(scored['latency_points'], 22)
        self.assertEqual(scored['quality_score'], 82)

    def test_home_score_is_diagnostic_and_uses_real_ttfb(self):
        services = {'telegram': {'status': 'available', 'ttfb_ms': 500},
                    'openai_api': {'status': 'available', 'ttfb_ms': 3000},
                    'gemini': {'status': 'available', 'ttfb_ms': 2000},
                    'claude': {'status': 'restricted', 'ttfb_ms': 100}}
        row = {'rounds': [{'services': services}],
               'deep': {'passed': True, 'telegram_api': {'latency_ms': 1000},
                        'services': {'services': {'instagram': {'passed': True}}}},
               'status': 'stable'}
        scored = node_quality.score_home_node(row)
        self.assertEqual(scored['confirmed_services'], 4)
        self.assertEqual(scored['service_points'], 60)
        self.assertEqual(scored['median_latency_ms'], 1500.0)
        self.assertEqual(scored['quality_score'], 68)
        self.assertEqual(row['status'], 'stable')

    def test_failed_node_must_reconfirm_before_republishing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            reports = root / 'reports'
            old = reports / 'old'
            old.mkdir(parents=True)
            (old / 'service_report.json').write_text(json.dumps({
                'complete': True, 'nodes': [checked_row('stable'), checked_row('failed', 'BLOCKED')]
            }), encoding='utf-8')
            history_path = root / 'history.json'
            first = [('secret-config-1', checked_row('stable')),
                     ('secret-config-2', checked_row('failed')),
                     ('secret-config-3', checked_row('new'))]
            node_quality.apply_checked_quality(first, history_path=history_path,
                                                reports_root=reports, run='run1')
            flags = {row['id']: row['publish_eligible'] for _url, row in first}
            self.assertEqual(flags, {'stable': True, 'failed': False, 'new': True})
            saved = history_path.read_text(encoding='utf-8')
            self.assertNotIn('secret-config', saved)
            second = [('secret-config-2', checked_row('failed'))]
            node_quality.apply_checked_quality(second, history_path=history_path,
                                                reports_root=reports, run='run2')
            self.assertTrue(second[0][1]['publish_eligible'])
            self.assertEqual(second[0][1]['quality_gate'], 'previous_and_current_pass')


if __name__ == '__main__':
    unittest.main()
