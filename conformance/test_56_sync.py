import json
import sqlite3
import unittest
import uuid
from pathlib import Path

from _support import ROOT
from agit8or_connect.catalog import load_catalog
from agit8or_connect.errors import ConnectError
from agit8or_connect.sync import prepare, apply_change


class SyncTests(unittest.TestCase):
    def setUp(self):
        root = Path(ROOT)
        self.catalog = load_catalog(str(root / 'catalog'))
        path = root / 'catalog/examples/rem0te-clientst0r-1/valid/rem0te.json'
        self.env = json.loads(path.read_text())['envelope']
        self.binding = dict(owner_id='host', connection_id='c1', peer_installation=self.env['sender'],
                            local_app='clientst0r', peer_app='rem0te', active=True, scopes=['events:publish'],
                            remote_tenant=self.env['tenant'], local_tenant='org-1',
                            negotiated={'rem0te-clientst0r': 1}, inbound_events=['alert.raised'])
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.executescript((root / 'integration/sync.sql').read_text())
        self.db.execute('CREATE TABLE tickets(revision INTEGER)')

    def receive(self, rev=1, fail=False, **fields):
        env = dict(self.env, data=dict(self.env['data'], revision=rev, **fields))
        change = prepare(self.catalog, self.binding, env)

        def write(c):
            self.db.execute('INSERT INTO tickets VALUES (?)', (c['revision'],))
            if fail:
                raise RuntimeError('rollback')

        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            return apply_change(self.db.cursor(), change, write, dialect='sqlite', placeholder='?')

    def test_retries_order_conflicts_and_isolation(self):
        with self.assertRaises(RuntimeError):
            self.receive(2, fail=True)
        self.assertEqual(self.receive(2), 'applied')
        self.assertEqual(self.receive(2), 'duplicate')
        with self.assertRaises(ConnectError):
            self.receive(3)
        for rev, expected, fields in [(1, 'stale', {}), (2, 'unchanged', {}),
                                      (2, 'conflict', {'asset_id': 'other'}), (3, 'applied', {})]:
            self.env['id'] = str(uuid.uuid4())
            self.assertEqual(self.receive(rev, **fields), expected)
        self.binding['connection_id'] = 'c2'
        self.assertEqual(self.receive(), 'applied')
        self.binding['owner_id'] = 'other'
        self.assertEqual(self.receive(), 'applied')
        self.assertEqual(self.db.execute('SELECT * FROM tickets').fetchall(), [(2,), (3,), (1,), (1,)])

    def test_direct_grants_only(self):
        for fields in [dict(active=False), dict(scopes=[]), dict(inbound_events=[]), dict(negotiated={}),
                       dict(remote_tenant='other'), dict(peer_installation='other'), dict(local_app='opnmgr')]:
            with self.assertRaises(ConnectError):
                prepare(self.catalog, dict(self.binding, **fields), self.env)
        for fields in [dict(origin='other'), dict(hops=1), dict(version=True), dict(data={})]:
            with self.assertRaises(ConnectError):
                prepare(self.catalog, self.binding, dict(self.env, **fields))


class HostKits(unittest.TestCase):
    def test_four_disabled_kits(self):
        import hashlib
        import subprocess
        import sys
        import tempfile

        with tempfile.TemporaryDirectory() as temp:
            for app in ('clientst0r', 'opnmgr', 'rem0te', 'st0r'):
                out = Path(temp) / app
                cmd = [sys.executable, str(Path(ROOT) / 'tools/host_kit.py'), '--app', app, '--output', str(out)]
                subprocess.run(cmd, check=True)
                conf = json.loads((out / 'host.json').read_text())
                self.assertFalse(conf['enabled'] or conf['grants'] or conf['connections'])
                peers = ['opnmgr', 'rem0te', 'st0r'] if app == 'clientst0r' else ['clientst0r']
                self.assertEqual(conf['allowed_peers'], peers)
                self.assertEqual(sorted(conf['candidate_routes']), peers)
                self.assertEqual(conf['hub'], 'clientst0r')
                self.assertEqual(conf['candidate_extensions'].pop('customer-directory'), [1])
                self.assertEqual(conf['directory'], dict(enabled=False, shared_ids=[], scope='customers:discover'))
                for kind, name, scope in [('company', 'msp-company', 'companies:read'),
                                          ('site', 'msp-site', 'sites:read'),
                                          ('contact', 'msp-contact', 'contacts:read')]:
                    self.assertEqual(conf['candidate_extensions'].pop(name), [1])
                    self.assertEqual(conf['msp_resources'][kind],
                                     dict(enabled=False, fields=[], shared_ids=[], scope=scope))
                shared = {'msp-asset': [1], 'msp-ticket-sync': [1]}
                if app in ('clientst0r', 'rem0te'):
                    shared['msp-endpoint-inventory'] = [1]
                self.assertEqual(conf['candidate_extensions'],
                                 dict(shared, **{a + '-clientst0r': [1] for a in (peers if app == 'clientst0r' else [app])}))
                for spoke, health in [('opnmgr', 'opnmgr.firewall.health'), ('rem0te', 'rem0te.device.health'),
                                      ('st0r', 'st0r.backup.health')]:
                    if app in ('clientst0r', spoke):
                        peer = spoke if app == 'clientst0r' else 'clientst0r'
                        direction = 'in' if app == 'clientst0r' else 'out'
                        self.assertIn(dict(profile=spoke+'-clientst0r/1', type=health, direction=direction),
                                      conf['candidate_routes'][peer])
                for rows in conf['candidate_routes'].values():
                    self.assertEqual({r['direction'] for r in rows}, {'in', 'out'})
                for name, digest in json.loads((out / 'SHA256SUMS.json').read_text()).items():
                    self.assertEqual(hashlib.sha256((out / name).read_bytes()).hexdigest(), digest)
                self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
