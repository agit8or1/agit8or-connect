"""Four reference peers, six distinct pairings. No installed application is required or implied."""
import itertools
import json
import unittest
import uuid
from pathlib import Path

from _support import ROOT
from agit8or_connect.sync import routes, prepare
from agit8or_connect.catalog import load_catalog
from agit8or_connect.reference_peer import Network, ReferencePeer
from agit8or_connect.scopes import Catalog, Scope, WRITE

ROOT_DIR = Path(ROOT) / 'catalog'
APPS = ('clientst0r', 'opnmgr', 'rem0te', 'st0r')
PUBLISH = 'events:publish'


def grant(remote, local):
    return [{'remote_tenant': remote, 'local_tenant': local, 'scopes': [PUBLISH]}]


def make_peer(app, network, catalog):
    extensions = {}
    accepted = set()
    for profile in catalog.profiles.values():
        if app in profile['applications']:
            ext = profile['extension']
            extensions[ext['name']] = [ext['version']]
            accepted.update(e['type'] for e in profile['events'] if e['receiver'] == app)
    scopes = Catalog([Scope(PUBLISH, 'Accept status events', WRITE, events=tuple(sorted(accepted)))])
    ip = '203.0.113.' + str(APPS.index(app) + 10)
    return ReferencePeer(f'https://{app}.example.test', network, quick_connect=True, source_address=ip,
                         egress=[ip + "/32"], app_type=app, catalog=scopes,
                         tenants={app + '-1': 'Example'}, extensions=extensions, profile_catalog=catalog)


class FourAppInterop(unittest.TestCase):
    def test_all_directions(self):
        self.matrix(False)
        self.matrix(True)

    def matrix(self, quick):
        net = Network()
        catalog = load_catalog(str(ROOT_DIR))
        peers = {app: make_peer(app, net, catalog) for app in APPS}
        delivered = set()
        connections = []
        for first, second in itertools.combinations(APPS, 2):
            a, b = peers[first], peers[second]
            at, bt = first + '-1', second + '-1'
            if quick:
                url = a.qc_start(b.base, requested_scopes=[PUBLISH])
                back = b.qc_authorize(b.qc_review(url))
                ac = a.qc_callback(back, proposed_tenants=[{'id': at}])
            else:
                ac = a.start_pairing(b.base, b.create_invitation(), requested_scopes=[PUBLISH],
                                 proposed_tenants=[{'id': at}])
            b.approve(ac.request_id, scopes=[PUBLISH], tenant_grants=grant(at, bt), requested_scopes=[PUBLISH])
            self.assertEqual(a.poll(ac.id), 'approved')
            bc = b.connections[b.requests[ac.request_id]]
            self.assertEqual(ac.sas, bc.sas)
            a.accept(ac.id, scopes=[PUBLISH], tenant_grants=grant(bt, at))
            connections.append((a, ac, b, bc))
            self.assertEqual(ac.negotiated, bc.negotiated)
            self.assertEqual(len(ac.negotiated), 1)
            name, version = next(iter(ac.negotiated.items()))
            pid = f'{name}/{version}'
            profile = catalog.profiles[pid]
            self.assertEqual(set(profile['applications']), {first, second})
            events = {e['type']: e for e in profile['events']}
            examples = ROOT_DIR / 'examples' / f'{name}-{version}' / 'valid'
            for path in sorted(examples.glob('*.json')):
                env = json.loads(path.read_text())['envelope']
                event = events[env['type']]
                sender, receiver = event['sender'], event['receiver']
                src, sc, dst, dc = (a, ac, b, bc) if sender == first else (b, bc, a, ac)
                with self.subTest(pair=pid, sender=sender, event=event['type']):
                    self.assertEqual(dst.app['type'], receiver)
                    self.assertIn(env['type'], dst.document()['events'])
                    self.assertEqual(catalog.validate_event_data(pid, env['type'], env['data']), [])
                    eid = str(uuid.uuid4())
                    tenant = sender + '-1'
                    def send(tenant_id, data):
                        return src.send_event(sc.id, env['type'], tenant_id, data, event_id=eid)
                    before = len(dc.received_events)
                    self.assertEqual(send(receiver + '-1', env['data']).status, 403)
                    self.assertEqual(send(tenant, {}).status, 400)
                    self.assertEqual(len(dc.received_events), before)
                    result = send(tenant, dict(env['data'], ignored_future_field='drop'))
                    self.assertEqual(result.status, 200, result.body)
                    self.assertEqual(dc.received_events[-1]['data'], env['data'])
                    self.assertEqual(json.loads(send(tenant, env['data']).body)['status'], 'duplicate')
                    self.assertEqual(len(dc.received_events), before + 1)
                    self.assertEqual(dst.grants.resolve(dc.id, tenant).local_tenant, receiver + '-1')
                    delivered.add((sender, receiver))
            # A valid signature and tenant grant alone cannot activate an unnegotiated profile.
            bc.negotiated.clear()
            inbound = next(e for e in events.values() if e['sender'] == first)
            self.assertEqual(a.send_event(ac.id, inbound['type'], at, {}).status, 403)
        self.assertEqual(delivered, set(itertools.permutations(APPS, 2)))
        self.assertTrue(all(len(p.connections) == 3 for p in peers.values()))
        for a, ac, b, bc in connections:
            b.revoke(bc.id)
            self.assertEqual(a.send_event(ac.id, 'alert.raised', a.app['type'] + '-1', {}).status, 401)


class SignedProfileExchange(unittest.TestCase):
    def test_signed_contracts(self):
        import os
        import shutil
        import subprocess
        from agit8or_connect import keys, webhooks

        catalog = load_catalog(str(ROOT_DIR))
        key = keys.generate_private_key()
        events = []
        for path in sorted((ROOT_DIR / 'examples').glob('*/valid/*.json')):
            pid = '/'.join(path.parents[1].name.rsplit('-', 1))
            env = json.loads(path.read_text())['envelope']
            body = webhooks.body_of(env)
            self.assertFalse(catalog.validate_event_data(pid, env['type'], env['data']))
            receiver, connection = str(uuid.uuid4()), str(uuid.uuid4())
            headers = webhooks.sign(key, connection_id=connection, event_id=env['id'], sender=env['sender'],
                                    receiver=receiver, body=body)
            profile = catalog.profiles[pid]
            event = next(x for x in profile['events'] if x['type'] == env['type'])
            ext = profile['extension']
            versions = {ext['name']: ext['version']}
            local, peer = event['receiver'], event['sender']
            binding = dict(owner_id='demo', connection_id=connection, peer_installation=env['sender'],
                           local_tenant='one', remote_tenant=env['tenant'], active=True,
                           local_app=local, peer_app=peer, negotiated=versions, scopes=[PUBLISH],
                           inbound_events=[env['type']])
            events.append(dict(binding=binding, expected=prepare(catalog, binding, env),
                               routes=routes(catalog, local, peer, versions), profile=pid, body=body.decode(), headers=headers, connectionId=connection,
                               sender=env['sender'], receiver=receiver))
        self.assertEqual({e['profile'] for e in events}, set(catalog.profiles))
        packet = dict(jwk=keys.public_jwk(key), events=events)
        workers = [('node', 'ts')]
        if os.environ.get('AGIT8OR_CONNECT_REQUIRE_PHP') == '1':
            workers.append(('php', 'php'))
        for runtime, suffix in workers:
            if not shutil.which(runtime) and runtime == 'node' and os.environ.get('CONFORMANCE_REQUIRE_NODE') != '1':
                self.skipTest('node not installed')
            proc = subprocess.run([runtime, str(Path(__file__).with_name('profile_worker.' + suffix))],
                                  input=json.dumps(packet), stdout=subprocess.PIPE, check=True, text=True, timeout=30)
            packet = json.loads(proc.stdout)
            self.assertEqual(len(packet['events']), len(events))
            for original, signed in zip(events, packet['events']):
                self.assertEqual(signed['body'], original['body'])
                eid, _ = webhooks.verify(signed['headers'], original['body'].encode(), keys.keyring([packet['jwk']]),
                                         sender=original['sender'], receiver=original['receiver'],
                                         connection_id=original['connectionId'])
                self.assertEqual(eid, json.loads(original['body'])['id'])
