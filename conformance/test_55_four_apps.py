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


def make_peer(app, network, catalog, hub_only=False):
    extensions = {}
    accepted = set()
    for profile in catalog.profiles.values():
        if hub_only and 'clientst0r' not in profile['applications']:
            continue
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

    def test_clientst0r_hub(self):
        self.matrix(False, hub_only=True)
        self.matrix(True, hub_only=True)

    def matrix(self, quick, hub_only=False):
        net = Network()
        catalog = load_catalog(str(ROOT_DIR))
        peers = {app: make_peer(app, net, catalog, hub_only) for app in APPS}
        delivered = set()
        connections = []
        pairs = [(a, b) for a, b in itertools.combinations(APPS, 2) if not hub_only or 'clientst0r' in (a, b)]
        for first, second in pairs:
            if hub_only and quick:
                first, second = second, first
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
            self.assertEqual(ac.negotiated, bc.negotiated)
            # Both installations take part in every negotiated profile: the pair profile, plus the shared msp-*
            # profiles when both apps are participants (those may define no direction between two spokes).
            shared = {p['extension']['name']: p['extension']['version'] for p in catalog.profiles.values()
                      if {first, second} <= set(p['applications'])
                      and (not hub_only or 'clientst0r' in p['applications'])}
            self.assertEqual(ac.negotiated, shared)
            pair = [pid for pid in catalog.profiles if pid in (f'{first}-{second}/1', f'{second}-{first}/1')]
            self.assertEqual(len(pair), 1)
            for name, version in sorted(ac.negotiated.items()):
                pid = f'{name}/{version}'
                self.exchange(catalog, pid, first, second, (a, ac, b, bc), delivered)
            connections.append((a, ac, b, bc))
            # A valid signature and tenant grant alone cannot activate an unnegotiated profile.
            bc.negotiated.clear()
            inbound = next(e for e in catalog.profiles[pair[0]]['events'] if e['sender'] == first)
            self.assertEqual(a.send_event(ac.id, inbound['type'], at, {}).status, 403)
        self.assertEqual(delivered, set(pairs) | {(b, a) for a, b in pairs})
        for app, peer in peers.items():
            self.assertEqual(len(peer.connections), 1 if hub_only and app != 'clientst0r' else 3)
        if hub_only:
            received = {e['type'] for c in peers['clientst0r'].connections.values() for e in c.received_events}
            self.assertTrue({'opnmgr.firewall.health', 'st0r.backup.health', 'rem0te.device.health',
                             'msp.endpoint.inventory', 'msp.ticket.correlate'} <= received)
            for spoke in APPS[1:]:
                got = {e['type'] for c in peers[spoke].connections.values() for e in c.received_events}
                self.assertTrue({'msp.asset.mapped', 'msp.ticket.sync'} <= got, spoke)
        for a, ac, b, bc in connections:
            b.revoke(bc.id)
            self.assertEqual(a.send_event(ac.id, 'alert.raised', a.app['type'] + '-1', {}).status, 401)

    def exchange(self, catalog, pid, first, second, pair, delivered):
        a, ac, b, bc = pair
        profile = catalog.profiles[pid]
        name, version = pid.split('/')
        examples = ROOT_DIR / 'examples' / f'{name}-{version}' / 'valid'
        for path in sorted(examples.glob('*.json')):
            env = json.loads(path.read_text())['envelope']
            event = next((e for e in profile['events'] if e['type'] == env['type']
                          and {e['sender'], e['receiver']} == {first, second}), None)
            if event is None:
                continue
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
        from agit8or_connect.directory import preview, EXTENSION, SCOPE
        binding = dict(owner_id='one', connection_id='pair', peer_installation='remote',
                       active=True, negotiated={EXTENSION: 1}, scopes=[SCOPE])
        response = dict(customers=[dict(id='1', label='Company', private='omit')])
        plan = preview(binding, response, lambda key: None)
        customer = dict(binding=binding, response=response, plan=plan)
        packet = dict(jwk=keys.public_jwk(key), events=events, customer=customer)
        workers = [('node', 'ts')]
        if os.environ.get('AGIT8OR_CONNECT_REQUIRE_PHP') == '1':
            workers.append(('php', 'php'))
        for runtime, suffix in workers:
            if not shutil.which(runtime) and runtime == 'node' and os.environ.get('CONFORMANCE_REQUIRE_NODE') != '1':
                self.skipTest('node not installed')
            proc = subprocess.run([runtime, str(Path(__file__).with_name('profile_worker.' + suffix))],
                                  input=json.dumps(packet), stdout=subprocess.PIPE, check=True, text=True, timeout=30)
            packet = json.loads(proc.stdout)
            packet['customer'] = customer
            self.assertEqual(len(packet['events']), len(events))
            for original, signed in zip(events, packet['events']):
                self.assertEqual(signed['body'], original['body'])
                eid, _ = webhooks.verify(signed['headers'], original['body'].encode(), keys.keyring([packet['jwk']]),
                                         sender=original['sender'], receiver=original['receiver'],
                                         connection_id=original['connectionId'])
                self.assertEqual(eid, json.loads(original['body'])['id'])


class DirectoryOnboarding(unittest.TestCase):
    def test_empty_installation_in_both_directions(self):
        from agit8or_connect.directory import EXTENSION, SCOPE, apply_customer, preview
        from agit8or_connect.scopes import READ
        from agit8or_connect.reference_peer import API
        from agit8or_connect.errors import ConnectError

        for spoke in APPS[1:]:
            for source, destination in [(spoke, 'clientst0r'), ('clientst0r', spoke)]:
                net = Network()
                scopes = Catalog([Scope(SCOPE, 'View selected names only', READ)])
                def peer(name, tenants):
                    return ReferencePeer(f'https://{name}.example.test', net, app_type=name, catalog=scopes,
                                         tenants=tenants, extensions={EXTENSION: [1]})
                src = peer(source, {'1': 'Example Co', '2': 'Private Co'})
                dst = peer(destination, {})
                ac = dst.start_pairing(src.base, src.create_invitation(), requested_scopes=[SCOPE])
                src.approve(ac.request_id, scopes=[SCOPE], tenant_grants=[])
                self.assertEqual(dst.poll(ac.id), 'approved')
                dst.accept(ac.id)
                bc = src.connections[src.requests[ac.request_id]]
                def fetch():
                    return dst.call(ac.id, 'GET', src.url(API + '/customer-directory'))
                self.assertEqual(json.loads(fetch().body), {'customers': []})
                bc.directory_ids.append('1')
                response = json.loads(fetch().body)
                self.assertEqual(response, {'customers': [{'id': '1', 'label': 'Example Co'}]})
                b = dict(active=True, owner_id='owner', connection_id=ac.id, peer_installation=src.installation_id,
                         negotiated=ac.negotiated, scopes=ac.outbound_scopes)
                links = {}
                def write(action, row, target):
                    self.assertEqual(action, 'create')
                    self.assertIsNone(target)
                    dst.tenants['created'] = row['label']
                    links[row['key']] = dict(local_id='created', local_label=row['label'], last_label=row['label'])
                row, = preview(b, response, links.get)
                self.assertEqual(dst.tenants, {})
                decision = dict(review=row['review'], action='create')
                self.assertEqual(apply_customer(b, response, links.get, decision, write), 'applied')
                self.assertEqual(dst.tenants, {'created': 'Example Co'})
                self.assertFalse(dst.grants.grants or src.grants.grants)
                with self.assertRaises(ConnectError):
                    apply_customer(b, response, links.get, decision, write)
                self.assertEqual(preview(b, response, links.get)[0]['action'], 'unchanged')
                src.tenants['1'] = 'Example Two'
                changed = json.loads(fetch().body)
                self.assertEqual(preview(b, changed, links.get)[0]['action'], 'rename')
                links[row['key']]['local_label'] = 'Local edit'
                self.assertEqual(preview(b, changed, links.get)[0]['action'], 'conflict')
                self.assertEqual(preview(dict(b, owner_id='another'), response, links.get)[0]['action'], 'new')
                bc.directory_ids.clear()
                self.assertEqual(json.loads(fetch().body), {'customers': []})
                bc.negotiated.clear()
                self.assertEqual(fetch().status, 403)
                src.revoke(bc.id)
                with self.assertRaises(ConnectError):
                    fetch()

    def test_deny_malformed_and_unapproved(self):
        from agit8or_connect.directory import directory, EXTENSION, SCOPE
        from agit8or_connect.errors import ConnectError
        row = {'id': 'one', 'label': 'Company'}
        for scopes, rows in [([], [row]), ([SCOPE], [row, row]), ([SCOPE], [{}]),
                             ([SCOPE], [dict(row, id='x' * 129)]), ([SCOPE], [dict(row, label='')]), ([SCOPE], [row] * 501)]:
            with self.assertRaises(ConnectError):
                directory({EXTENSION: 1}, scopes, rows)
