from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from frame_gate import Budget, Unavailable
from scenario import exercise, install


class GateTests(unittest.TestCase):
    def test_reduction_on_real_tcp_preserves_inflight_and_session(self):
        bad, new, rejected, old, fresh = exercise()
        self.assertEqual(bad, {'error': 'invalid budget profile'})
        self.assertEqual(new, {'revision': 2, 'budget': 6, 'inflight': 12})
        self.assertEqual(rejected, {'error': 'byte budget exhausted'})
        self.assertEqual(old, ({'size': 12, 'revision': 1}, bytes(range(12))))
        self.assertEqual(fresh, ({'size': 6, 'revision': 2}, bytes(range(6))))

    def test_failed_reservation_releases_capacity(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'profile.json'
            install(path, 1, 16)
            budget = Budget(path)
            with self.assertRaises(RuntimeError), budget.reserve(16):
                with self.assertRaises(Unavailable):
                    with budget.reserve(1):
                        self.fail('unexpected admission')
                raise RuntimeError('transfer failed')
            self.assertEqual(budget.state()['inflight'], 0)
            with self.assertRaisesRegex(ValueError, 'revision must increase'):
                budget.reload()
