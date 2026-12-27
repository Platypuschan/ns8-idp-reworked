"""Producer outbox occupancy and invalid files are part of the Guardian status (F3)."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'imageroot/pypkg'))
import idpguardian as g  # noqa: E402
from guardian_report_auth import Spool  # noqa: E402


class OutboxState(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name); self.outbox = self.state / 'outbox'; self.outbox.mkdir(mode=0o700)
        self.me = os.getuid()
        g.save_config(self.state, {'enabled': True, 'endpoint': 'http://127.0.0.1:9/v1/events', 'token': 'fixture', 'trusted_proxy_addresses': ['127.0.0.1/32']})
        self.spool = Spool(self.state / 'guardian/events.db')

    def bad(self, n, content='{'):
        names = []
        for _ in range(n):
            p = self.outbox / (str(uuid.uuid4()) + '.json'); p.write_text(content); p.chmod(0o600); names.append(p.name)
        return names

    def good(self):
        i = str(uuid.uuid4()); p = self.outbox / (i + '.json')
        p.write_text(json.dumps({'schema_version': 1, 'id': i, 'occurred_at': '2026-12-27T12:00:00Z', 'event': 'authentication_failed', 'source_ip': '198.51.100.9'})); p.chmod(0o600)
        return p

    def run_sender(self, batch=100):
        result = g.import_outbox(self.outbox, self.spool, owner=self.me, batch=batch)
        outcome = dict(result, sent=0, quarantined=0, has_pending=bool(self.spool.pending(1)) or result['outbox_backlog'] > 0)
        g.record_delivery(self.state, outcome)
        return result

    def test_full_invalid_outbox_is_degraded_with_reasons(self):
        g.record_delivery(self.state, {'sent': 1, 'has_pending': False, 'quarantined': 0})     # an earlier acknowledged delivery
        self.assertEqual(g.status(self.state)['state'], 'delivering')
        self.bad(g.LIMIT)
        self.run_sender()
        st = g.status(self.state)
        self.assertEqual(st['state'], 'degraded')
        self.assertEqual((st['outbox_files'], st['outbox_invalid']), (g.LIMIT, g.LIMIT))
        self.assertIn('producer_outbox_full', st['degraded_reasons'])
        self.assertIn('invalid_outbox_files', st['degraded_reasons'])
        self.assertEqual(len(list(self.outbox.glob('*.json'))), g.LIMIT, 'nothing deleted')

    def test_nearly_full_is_reported_before_events_are_lost(self):
        self.bad(g.LIMIT * 9 // 10)
        self.run_sender()
        self.assertIn('producer_outbox_nearly_full', g.status(self.state)['degraded_reasons'])

    def test_batch_remainder_counts_as_waiting_not_as_healthy(self):
        for _ in range(5): self.good()
        r = self.run_sender(batch=2)
        self.assertEqual((r['imported'], r['outbox_backlog']), (2, 3))
        st = g.status(self.state)
        self.assertEqual(st['pending'], 1); self.assertIn('outbox_backlog', st['degraded_reasons'])
        self.run_sender(batch=100)
        self.assertEqual(g.status(self.state)['outbox_backlog'], 0)

    def test_quarantine_moves_only_invalid_files_unchanged_and_never_deletes(self):
        bad = self.bad(30) + self.bad(5, content='{"id": 1}')
        stray = self.outbox / 'stray.txt'; stray.write_text('x'); stray.chmod(0o600)
        good = self.good()
        before = {n: ((self.outbox / n).read_bytes(), (self.outbox / n).stat().st_mtime_ns) for n in bad}
        result = g.quarantine_invalid(self.outbox, self.state / 'invalid', owner=self.me)
        self.assertEqual(result, {'moved': 36, 'kept': 1})
        self.assertTrue(good.exists(), 'a valid event is left for the importer')
        quarantine = self.state / 'invalid'
        self.assertEqual(sorted(p.name for p in quarantine.iterdir()), sorted(bad + ['stray.txt']))
        for n, (data, mtime) in before.items():
            self.assertEqual(((quarantine / n).read_bytes(), (quarantine / n).stat().st_mtime_ns), (data, mtime), 'content and mtime preserved')
        self.assertEqual(len(list(self.outbox.glob('*.json'))), 1)
        self.run_sender()
        self.assertEqual(g.status(self.state)['outbox_invalid'], 0)

    def test_recovery_is_bounded_and_repeatable(self):
        self.bad(25)
        a = g.quarantine_invalid(self.outbox, self.state / 'invalid', owner=self.me, limit=10)
        b = g.quarantine_invalid(self.outbox, self.state / 'invalid', owner=self.me, limit=100)
        self.assertEqual((a['moved'], b['moved']), (10, 15))
        self.assertEqual(g.quarantine_invalid(self.outbox, self.state / 'invalid', owner=self.me)['moved'], 0)

    def test_name_collision_in_the_quarantine_keeps_both_files(self):
        names = self.bad(1)
        q = self.state / 'invalid'; q.mkdir(mode=0o700); (q / names[0]).write_text('older'); (q / names[0]).chmod(0o600)
        g.quarantine_invalid(self.outbox, q, owner=self.me)
        self.assertEqual(len(list(q.iterdir())), 2)
        self.assertEqual((q / names[0]).read_text(), 'older')

    def test_a_full_quarantine_refuses_instead_of_filling_the_disk(self):
        q = self.state / 'invalid'; q.mkdir(mode=0o700); self.bad(1)
        old = g.QUARANTINE_LIMIT; g.QUARANTINE_LIMIT = 2
        try:
            for i in range(2): (q / f'x{i}').write_text('x')
            with self.assertRaises(OverflowError): g.quarantine_invalid(self.outbox, q, owner=self.me)
        finally: g.QUARANTINE_LIMIT = old

    def test_status_of_a_healthy_idle_outbox_is_unchanged(self):
        g.record_delivery(self.state, {'sent': 1, 'has_pending': False, 'quarantined': 0})
        self.run_sender()
        st = g.status(self.state)
        self.assertEqual((st['state'], st['degraded_reasons'], st['end_to_end_verified']), ('delivering', [], True))


if __name__ == '__main__':
    unittest.main()
