import tempfile
import unittest
from pathlib import Path

import app as kubeguard_app


class KubeGuardTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        kubeguard_app.DB_PATH = Path(self.tmp_dir.name) / 'test.db'
        kubeguard_app.init_db(reset=True)
        self.client = kubeguard_app.app.test_client()

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_home_page(self) -> None:
        res = self.client.get('/')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'KubeGuard', res.data)

    def test_pods_baseline_scoring(self) -> None:
        res = self.client.get('/api/pods')
        self.assertEqual(res.status_code, 200)
        pods = {p['name']: p for p in res.get_json()}
        self.assertEqual(len(pods), 6)

        # Legitimate high-CPU workload should stay below alert threshold
        self.assertEqual(pods['batch-job']['score'], 20)
        self.assertFalse(pods['batch-job']['alert'])

        # Cryptojacking workload should be flagged
        self.assertEqual(pods['payment-worker']['score'], 95)
        self.assertTrue(pods['payment-worker']['alert'])
        self.assertEqual(pods['payment-worker']['severity'], 'Critical')

        # Image drift workload
        self.assertTrue(pods['staging-worker']['drift'])

    def test_isolate_requires_approval_and_alert(self) -> None:
        # Reject without approval
        res = self.client.post('/api/isolate', json={'name': 'payment-worker', 'approved': False})
        self.assertEqual(res.status_code, 400)

        # Reject non-flagged workload
        res = self.client.post('/api/isolate', json={'name': 'batch-job', 'approved': True})
        self.assertEqual(res.status_code, 400)

        # Succeed for flagged workload with approval
        res = self.client.post(
            '/api/isolate',
            json={'name': 'payment-worker', 'approved': True, 'note': 'Quarantined in test'},
        )
        self.assertEqual(res.status_code, 200)

        pods = {p['name']: p for p in self.client.get('/api/pods').get_json()}
        self.assertEqual(pods['payment-worker']['status'], 'Isolated')

        history = self.client.get('/api/history').get_json()
        self.assertTrue(any(h['pod'] == 'payment-worker' and 'NetworkPolicy' in h['action'] for h in history))

    def test_restore_and_notes(self) -> None:
        self.client.post('/api/isolate', json={'name': 'payment-worker', 'approved': True})
        res = self.client.post('/api/restore', json={'name': 'payment-worker', 'approved': True})
        self.assertEqual(res.status_code, 200)

        res_note = self.client.post('/api/pods/web-api/note', json={'note': 'Verified healthy'})
        self.assertEqual(res_note.status_code, 200)

        pods = {p['name']: p for p in self.client.get('/api/pods').get_json()}
        self.assertEqual(pods['payment-worker']['status'], 'Running')
        self.assertEqual(pods['web-api']['analyst_note'], 'Verified healthy')

    def test_simulate_and_reset(self) -> None:
        res = self.client.post('/api/simulate', json={'scenario': 'cryptojacker'})
        self.assertEqual(res.status_code, 200)
        pods = {p['name']: p for p in self.client.get('/api/pods').get_json()}
        self.assertIn('rogue-miner-01', pods)
        self.assertTrue(pods['rogue-miner-01']['alert'])

        res_reset = self.client.post('/api/reset')
        self.assertEqual(res_reset.status_code, 200)
        pods_after = {p['name']: p for p in self.client.get('/api/pods').get_json()}
        self.assertNotIn('rogue-miner-01', pods_after)
        self.assertEqual(len(pods_after), 6)


if __name__ == '__main__':
    unittest.main()
