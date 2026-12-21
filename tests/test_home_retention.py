"""Generated report retention must be bounded and keep the active run."""
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))

import home_background


class HomeRetentionTests(unittest.TestCase):
    def test_keeps_recent_runs_active_run_and_unrelated_data(self):
        with tempfile.TemporaryDirectory() as temporary:
            data = Path(temporary)
            runs = data / 'home_runs'
            logs = data / 'home_background_logs'
            runs.mkdir()
            logs.mkdir()
            for index in range(8):
                run = runs / f'run{index:02d}'
                run.mkdir()
                (run / 'report.json').write_bytes(b'x' * (index + 1))
                stamp = 1_800_000_000 + index
                os.utime(run, (stamp, stamp))
            for index in range(6):
                log = logs / f'run{index:02d}.log'
                log.write_bytes(b'x' * (index + 1))
                stamp = 1_800_000_000 + index
                os.utime(log, (stamp, stamp))
            unrelated = data / 'saved_subs'
            unrelated.mkdir()
            (unrelated / 'keep.txt').write_text('keep', encoding='utf-8')

            removed = home_background.prune_generated_history(
                data, current_run=runs / 'run00', keep_runs=3, keep_logs=2)

            self.assertEqual({path.name for path in runs.iterdir()},
                             {'run00', 'run06', 'run07'})
            self.assertEqual({path.name for path in logs.iterdir()},
                             {'run04.log', 'run05.log'})
            self.assertEqual((unrelated / 'keep.txt').read_text(encoding='utf-8'), 'keep')
            self.assertEqual(removed['runs'], 5)
            self.assertEqual(removed['logs'], 4)
            self.assertGreater(removed['bytes'], 0)


if __name__ == '__main__':
    unittest.main()
