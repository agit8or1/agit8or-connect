"""Application catalog: schema validation, consistency rules, release manifest/signature verification, rollback
guard, capability-expansion review, the public-data guard, and the opnmgr-clientst0r/1 contract fixtures."""
import glob
import json
import os
import shutil
import tempfile
import unittest

from agit8or_connect import catalog as cat
from agit8or_connect.keys import generate_private_key, private_key_from_seed

HERE = os.path.dirname(os.path.abspath(__file__))
CATALOG = os.path.normpath(os.path.join(HERE, '..', '..', '..', 'catalog'))
PROFILE = 'opnmgr-clientst0r/1'
EXAMPLES = os.path.join(CATALOG, 'examples', 'opnmgr-clientst0r-1')


def _write(path, obj):
    with open(path, 'w', encoding='utf-8') as f:
        f.write(json.dumps(obj, indent=2) + '\n')


class Copy:
    """A writable copy of the repository catalog."""

    def __enter__(self):
        self.tmp = tempfile.mkdtemp()
        self.root = os.path.join(self.tmp, 'catalog')
        shutil.copytree(CATALOG, self.root)
        for n in (cat.MANIFEST, cat.SIGNATURE):
            p = os.path.join(self.root, n)
            if os.path.exists(p):
                os.remove(p)
        return self

    def __exit__(self, *a):
        shutil.rmtree(self.tmp)

    def app(self, app_id):
        with open(os.path.join(self.root, 'applications', f'{app_id}.json')) as f:
            return json.load(f)

    def put_app(self, doc):
        _write(os.path.join(self.root, 'applications', f'{doc["id"]}.json'), doc)

    def release(self, version='1.0.0', key=None):
        m = cat.build_manifest(self.root, version)
        _write(os.path.join(self.root, cat.MANIFEST), m)
        if key is not None:
            _write(os.path.join(self.root, cat.SIGNATURE), cat.sign_manifest(m, key))
        return m


class RepositoryCatalog(unittest.TestCase):
    def test_loads_and_validates(self):
        c = cat.load_catalog(CATALOG)
        for app in ('clientst0r', 'opnmgr', 'rem0te', 'office-unbound', 'depl0y', 'st0r', 'm0nitor'):
            self.assertIn(app, c.applications)
        self.assertIn(PROFILE, c.profiles)

    def test_aliases_resolve(self):
        c = cat.load_catalog(CATALOG)
        self.assertEqual(c.application('OPNManager')['id'], 'opnmgr')
        self.assertEqual(c.application('Clientst0r')['id'], 'clientst0r')
        self.assertIsNone(c.application('nonexistent'))

    def test_manifest_current_and_public(self):
        with open(os.path.join(CATALOG, cat.MANIFEST)) as f:
            m = json.load(f)
        self.assertEqual(cat.build_manifest(CATALOG, m['catalog_version']), m, 'run tools/build_catalog.py --write-manifest')
        self.assertEqual(cat.sensitive_findings(CATALOG), [])

    def test_identifiers_compatible_with_clientst0r(self):
        # Clientst0r's built-in list (connect/catalog.py) already uses these; they must not change.
        c = cat.load_catalog(CATALOG)
        for app in ('clientst0r', 'rem0te', 'office-unbound', 'm0nitor'):
            self.assertIn(app, c.applications)
        with open(os.path.join(CATALOG, 'reserved-identifiers.json')) as f:
            reserved = json.load(f)['identifiers']
        for r in reserved:
            self.assertIsNone(c.application(r), f'{r} is reserved')

    def test_honest_availability(self):
        c = cat.load_catalog(CATALOG)
        # OPNManager shipped its connector in 3.86.0 as a preview: preview, never 'available'.
        op = c.applications['opnmgr']['connect']
        self.assertEqual(op['status'], 'preview')
        for item in op['scopes'] + op['events']:
            self.assertEqual(item['status'], 'planned' if item.get('scope') == 'customers:discover' else 'preview')
        for app in ('opnmgr', 'rem0te', 'st0r', 'clientst0r'):
            self.assertIn(dict(scope='customers:discover', risk='read', status='planned'),
                          c.applications[app]['connect']['scopes'])
        for profile in op['profiles']:
            self.assertEqual(profile['status'], 'preview' if profile['id'] == PROFILE else 'planned')
        # Agit8or Connect itself is a preview, so no application claims 'available' Connect support.
        for app in c.applications.values():
            self.assertNotEqual(app['connect']['status'], 'available', app['id'])
        self.assertEqual(c.profiles[PROFILE]['status'], 'planned')

    def test_no_member_can_grant_or_trust(self):
        # Structural: the schema refuses any member that is not descriptive (additionalProperties: false).
        with Copy() as cp:
            doc = cp.app('clientst0r')
            for evil in ({'granted_scopes': ['events:publish']}, {'approved_sources': ['203.0.113.5']},
                         {'trusted_keys': ['x']}, {'auto_approve': True}, {'plugin': 'https://github.com/x/y'}):
                bad = dict(doc, **evil)
                cp.put_app(bad)
                with self.assertRaises(cat.CatalogError, msg=str(evil)):
                    cat.load_catalog(cp.root)
            cp.put_app(doc)
            cat.load_catalog(cp.root)


class ConsistencyRules(unittest.TestCase):
    def test_planned_connect_cannot_advertise_available_items(self):
        with Copy() as cp:
            d = cp.app('rem0te')
            d['connect']['scopes'] = [{'scope': 'connection:read', 'risk': 'read', 'status': 'available'}]
            cp.put_app(d)
            with self.assertRaises(cat.CatalogError) as e:
                cat.load_catalog(cp.root)
            self.assertIn('advertised as usable', str(e.exception))

    def test_quick_connect_needs_connect(self):
        with Copy() as cp:
            d = cp.app('depl0y')
            d['connect']['quick_connect'] = 'available'
            cp.put_app(d)
            with self.assertRaises(cat.CatalogError):
                cat.load_catalog(cp.root)

    def test_duplicate_alias_refused(self):
        with Copy() as cp:
            d = cp.app('st0r')
            d['aliases'] = ['OPNManager']
            cp.put_app(d)
            with self.assertRaises(cat.CatalogError):
                cat.load_catalog(cp.root)

    def test_html_and_images_refused(self):
        with Copy() as cp:
            d = cp.app('st0r')
            d['icon'] = {'monogram': '<b>', 'color': '#123456'}
            cp.put_app(d)
            with self.assertRaises(cat.CatalogError):
                cat.load_catalog(cp.root)
            d['icon'] = {'monogram': 'S0', 'color': '#123456', 'url': 'https://github.com/x.svg'}
            cp.put_app(d)
            with self.assertRaises(cat.CatalogError):
                cat.load_catalog(cp.root)

    def test_installation_urls_refused(self):
        with Copy() as cp:
            d = cp.app('st0r')
            d['documentation'] = 'https://st0r.customer-msp.net/docs'
            cp.put_app(d)
            with self.assertRaises(cat.CatalogError):
                cat.load_catalog(cp.root)

    def test_unknown_schema_keyword_refused(self):
        self.assertTrue(cat.schema_errors({'type': 'string', 'format': 'uri'}, 'x', {}))


class ReleaseVerification(unittest.TestCase):
    def setUp(self):
        self.key = private_key_from_seed(bytes(range(32)))  # test-only

    def test_signed_release_verifies(self):
        with Copy() as cp:
            cp.release('1.0.0', self.key)
            c = cat.verify_release(cp.root, trusted_keys=[self.key.public_key()])
            self.assertEqual(c.version, '1.0.0')

    def test_requires_a_trust_anchor(self):
        with Copy() as cp:
            cp.release('1.0.0', self.key)
            with self.assertRaises(cat.CatalogError) as e:
                cat.verify_release(cp.root)
            self.assertEqual(e.exception.code, 'catalog_untrusted')

    def test_untrusted_key_refused(self):
        with Copy() as cp:
            cp.release('1.0.0', generate_private_key())
            with self.assertRaises(cat.CatalogError) as e:
                cat.verify_release(cp.root, trusted_keys=[self.key.public_key()])
            self.assertEqual(e.exception.code, 'catalog_bad_signature')

    def test_unsigned_refused_when_keys_required(self):
        with Copy() as cp:
            cp.release('1.0.0')
            with self.assertRaises(cat.CatalogError) as e:
                cat.verify_release(cp.root, trusted_keys=[self.key.public_key()])
            self.assertEqual(e.exception.code, 'catalog_unsigned')

    def test_changed_file_after_signing_refused(self):
        with Copy() as cp:
            cp.release('1.0.0', self.key)
            d = cp.app('rem0te')
            d['connect']['status'] = 'available'   # an attempted capability expansion
            cp.put_app(d)
            with self.assertRaises(cat.CatalogError) as e:
                cat.verify_release(cp.root, trusted_keys=[self.key.public_key()])
            self.assertEqual(e.exception.code, 'catalog_files_mismatch')

    def test_added_file_refused(self):
        with Copy() as cp:
            cp.release('1.0.0', self.key)
            _write(os.path.join(cp.root, 'applications', 'extra.json'), {'x': 1})
            with self.assertRaises(cat.CatalogError) as e:
                cat.verify_release(cp.root, trusted_keys=[self.key.public_key()])
            self.assertEqual(e.exception.code, 'catalog_files_mismatch')

    def test_rewritten_manifest_breaks_signature(self):
        with Copy() as cp:
            m = cp.release('1.0.0', self.key)
            m['catalog_version'] = '9.9.9'
            _write(os.path.join(cp.root, cat.MANIFEST), m)
            with self.assertRaises(cat.CatalogError) as e:
                cat.verify_release(cp.root, trusted_keys=[self.key.public_key()])
            self.assertEqual(e.exception.code, 'catalog_bad_signature')

    def test_pinned_digest(self):
        with Copy() as cp:
            m = cp.release('1.0.0')
            cat.verify_release(cp.root, pinned_manifest_sha256=cat.manifest_digest(m))
            with self.assertRaises(cat.CatalogError) as e:
                cat.verify_release(cp.root, pinned_manifest_sha256='0' * 64)
            self.assertEqual(e.exception.code, 'catalog_digest_mismatch')

    def test_rollback_guard(self):
        with Copy() as cp:
            cp.release('1.2.0', self.key)
            with self.assertRaises(cat.CatalogError) as e:
                cat.verify_release(cp.root, trusted_keys=[self.key.public_key()], min_version='1.3.0')
            self.assertEqual(e.exception.code, 'catalog_rollback')
            # An explicit administrator rollback names the older version.
            cat.verify_release(cp.root, trusted_keys=[self.key.public_key()], min_version='1.2.0')

    def test_oversized_and_malformed_files(self):
        with Copy() as cp:
            with open(os.path.join(cp.root, 'applications', 'st0r.json'), 'w') as f:
                f.write('{not json')
            with self.assertRaises(cat.CatalogError) as e:
                cat.load_catalog(cp.root)
            self.assertEqual(e.exception.code, 'catalog_malformed')
            with open(os.path.join(cp.root, 'applications', 'st0r.json'), 'w') as f:
                f.write(' ' * (cat.MAX_FILE_BYTES + 1))
            with self.assertRaises(cat.CatalogError) as e:
                cat.load_catalog(cp.root)
            self.assertEqual(e.exception.code, 'catalog_file_too_large')


class ExpansionReview(unittest.TestCase):
    def test_expansions_listed(self):
        old = cat.load_catalog(CATALOG)
        with Copy() as cp:
            d = cp.app('rem0te')
            d['connect']['status'] = 'preview'
            d['connect']['scopes'] = [{'scope': 'connection:read', 'risk': 'read', 'status': 'preview'},
                                      {'scope': 'remote_actions:execute', 'risk': 'high_risk', 'status': 'planned'}]
            cp.put_app(d)
            new = cat.load_catalog(cp.root)
        found = cat.capability_expansions(old, new)
        self.assertTrue(any('rem0te: connect.status planned -> preview' in f for f in found), found)
        self.assertTrue(any('new scope connection:read' in f for f in found), found)
        self.assertTrue(any('new scope remote_actions:execute' in f for f in found), found)
        self.assertEqual(cat.capability_expansions(old, old), [])


class PublicDataGuard(unittest.TestCase):
    def test_detects_sensitive_content(self):
        cases = {
            'private_key': {'notes': ['-----BEGIN PRIVATE KEY----- abc']},
            'jwt_or_jws': {'notes': ['eyJhbGciOiJFZERTQSJ9.eyJpc3MiOiJ4In0.sig']},
            'IPv4': {'notes': ['reach it at 10.1.2.3']},
            'URL host': {'notes': ['https://msp-installation.net/connect']},
            'e-mail': {'notes': ['ask admin@realcompany.com']},
            'pairing_code': {'notes': ['code K7Q2M-9ZX4T']},
            'secret_member': {'x': {'api_key': 'abcd1234'}},
        }
        for label, extra in cases.items():
            with Copy() as cp:
                _write(os.path.join(cp.root, 'examples', 'leak.json'), extra)
                found = cat.sensitive_findings(cp.root)
                self.assertTrue(any(label in f for f in found), (label, found))

    def test_documentation_values_allowed(self):
        with Copy() as cp:
            _write(os.path.join(cp.root, 'examples', 'ok.json'),
                   {'a': '203.0.113.7', 'b': 'https://opnmgr.example.test', 'c': 'ops@example.com'})
            self.assertEqual(cat.sensitive_findings(cp.root), [])


class ProfileContract(unittest.TestCase):
    """opnmgr-clientst0r/1 fixtures: shared by OPNManager and Clientst0r as contract tests."""

    def setUp(self):
        self.c = cat.load_catalog(CATALOG)

    def fixtures(self, kind):
        out = []
        for f in sorted(glob.glob(os.path.join(EXAMPLES, kind, '*.json'))):
            with open(f) as fh:
                out.append((os.path.basename(f), json.load(fh)['envelope']))
        self.assertTrue(out)
        return out

    def test_valid_fixtures(self):
        prof = self.c.profiles[PROFILE]
        senders = {e['type']: e['sender'] for e in prof['events']}
        for name, env in self.fixtures('valid'):
            self.assertEqual(self.c.validate_event_data(PROFILE, env['type'], env['data']), [], name)
            self.assertEqual(env['hops'], 0, name)
            self.assertIn(env['type'], senders, name)

    def test_invalid_fixtures_rejected(self):
        for name, env in self.fixtures('invalid'):
            self.assertTrue(self.c.validate_event_data(PROFILE, env['type'], env['data']), name)

    def test_receiver_outcomes(self):
        # PROTOCOL.md section 3: a receiver ignores unknown members - it drops them (never stores them) and
        # validates the rest - but refuses data whose declared members are wrong.
        for f in sorted(glob.glob(os.path.join(EXAMPLES, 'invalid', '*.json'))):
            with open(f) as fh:
                doc = json.load(fh)
            env, want = doc['envelope'], doc['receiver_outcome']
            cleaned, errs = self.c.receive_event_data(PROFILE, env['type'], env['data'])
            name = os.path.basename(f)
            if want == 'refused':
                self.assertTrue(errs, name)
            else:
                self.assertEqual(errs, [], name)
                text = json.dumps(cleaned)
                self.assertNotIn('psk', text, name)
                self.assertNotIn('private_note', text, name)
        for name, env in self.fixtures('valid'):
            cleaned, errs = self.c.receive_event_data(PROFILE, env['type'], env['data'])
            self.assertEqual((cleaned, errs), (env['data'], []), name)

    def test_incident_identity_and_ordering(self):
        incident = [e for _, e in self.fixtures('valid') if e['type'].startswith('alert.')
                    and e['data']['incident_id'] == 'inc-1042']
        revs = [e['data']['revision'] for e in incident]
        self.assertEqual(revs, sorted(revs))
        self.assertEqual(len({e['correlation_id'] for e in incident}), 1, 'one correlation id per incident')
        reopened = [e for e in incident if e['data']['reopened']]
        self.assertEqual(reopened[0]['type'], 'alert.updated')

    def test_ticket_events_point_back(self):
        raised = {e['id']: e for _, e in self.fixtures('valid') if e['type'] == 'alert.raised'}
        for name, env in self.fixtures('valid'):
            if env['type'].startswith('clientst0r.ticket.'):
                self.assertIn(env['causation_id'], raised, name)
                self.assertEqual(raised[env['causation_id']]['data']['incident_id'], env['data']['incident_id'])

    def test_tenant_is_the_senders_own_id(self):
        # PROTOCOL.md section 8: a request or event names the tenant in the SENDER's namespace (Agit8or-Tenant: R,
        # "the caller's id"); the receiver resolves it through its grant for this connection.
        for name, env in self.fixtures('valid'):
            if env['type'].startswith('clientst0r.'):
                self.assertTrue(env['tenant'].startswith('org-'), name)
            else:
                self.assertTrue(env['tenant'].startswith('cust-'), name)

    def test_profile_types_listed_in_both_applications(self):
        prof = self.c.profiles[PROFILE]
        for ev in prof['events']:
            for app_id, direction in ((ev['sender'], 'publishes'), (ev['receiver'], 'accepts')):
                listed = {(e['type'], e['direction']) for e in self.c.applications[app_id]['connect']['events']}
                self.assertIn((ev['type'], direction), listed, f'{app_id} {direction} {ev["type"]}')


class MspContractFixtures(unittest.TestCase):
    """msp-* fixtures (docs/profiles/MSP_SHARED_CONTRACTS.md): sender strict, receiver drops unknown members."""
    PROFILES = ('msp-asset/1', 'msp-ticket-sync/1', 'msp-endpoint-inventory/1')
    FORBIDDEN = ('password', 'secret', 'token', 'private_key', 'api_key', 'credential', 'note', 'iban', 'card')

    def setUp(self):
        self.c = cat.load_catalog(CATALOG)

    def docs(self, pid, kind):
        d = os.path.join(CATALOG, 'examples', pid.replace('/', '-'), kind)
        out = []
        for f in sorted(glob.glob(os.path.join(d, '*.json'))):
            with open(f) as fh:
                out.append((os.path.basename(f), json.load(fh)))
        self.assertTrue(out, d)
        return out

    def test_fixtures(self):
        for pid in self.PROFILES:
            self.assertEqual(self.c.profiles[pid]['status'], 'planned')
            for name, doc in self.docs(pid, 'valid'):
                env = doc['envelope']
                self.assertEqual(self.c.validate_event_data(pid, env['type'], env['data']), [], name)
                self.assertEqual(self.c.receive_event_data(pid, env['type'], env['data']), (env['data'], []), name)
            for name, doc in self.docs(pid, 'invalid'):
                env = doc['envelope']
                self.assertTrue(self.c.validate_event_data(pid, env['type'], env['data']), name)
                cleaned, errs = self.c.receive_event_data(pid, env['type'], env['data'])
                if doc['receiver_outcome'] == 'refused':
                    self.assertTrue(errs, name)
                else:
                    self.assertEqual(errs, [], name)
                    self.assertNotIn(doc['dropped'], json.dumps(cleaned), name)

    def test_no_credential_or_note_member(self):
        def names(schema):
            for k, v in schema.get('properties', {}).items():
                yield k
                yield from names(v)
            if isinstance(schema.get('items'), dict):
                yield from names(schema['items'])
        for name, schema in self.c.schemas.items():
            if name.startswith('msp.') and name != 'msp.ticket-1':
                for member in names(schema):
                    self.assertFalse(any(w in member for w in self.FORBIDDEN), f'{name}: {member}')
                self.assertFalse(schema.get('additionalProperties', True), name)

    def test_events_listed_by_the_hub(self):
        listed = {(e['type'], e['direction']) for e in self.c.applications['clientst0r']['connect']['events']}
        for pid in self.PROFILES:
            for ev in self.c.profiles[pid]['events']:
                direction = 'publishes' if ev['sender'] == 'clientst0r' else 'accepts'
                self.assertIn((ev['type'], direction), listed, ev['type'])


if __name__ == '__main__':
    unittest.main()
