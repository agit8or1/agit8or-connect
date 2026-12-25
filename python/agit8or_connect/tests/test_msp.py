"""msp-* helpers against the shared vectors (test-vectors/msp-contracts.json) plus properties the vectors imply."""
import json
import os
import unittest

from agit8or_connect import msp
from agit8or_connect.catalog import load_catalog
from agit8or_connect.errors import ConnectError

HERE = os.path.dirname(os.path.abspath(__file__))
DIR = os.environ.get('AGIT8OR_CONNECT_VECTORS') or os.path.join(HERE, '..', '..', '..', 'test-vectors')
CATALOG = os.path.normpath(os.path.join(HERE, '..', '..', '..', 'catalog'))


def run(fn):
    try:
        return None, fn()
    except ConnectError as e:
        return e.code, None


class MspVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(DIR, 'msp-contracts.json'), encoding='utf-8') as f:
            cls.v = json.load(f)
        cls.c = load_catalog(CATALOG)

    def test_constants(self):
        self.assertIn('TEST-ONLY', self.v['notice'])
        self.assertEqual(self.v['resources'], {k: list(r) for k, r in msp.RESOURCES.items()})
        self.assertEqual(self.v['sensitive_fields'], msp.SENSITIVE_FIELDS)

    def test_select(self):
        for i, case in enumerate(self.v['select']):
            got = run(lambda: msp.select_fields(self.c, case['schema'], case['data'], case['approved']))
            self.assertEqual(got, (case['error'], case['expect']), i)

    def test_export(self):
        for i, case in enumerate(self.v['export']):
            got = run(lambda: msp.export_records(self.c, case['kind'], case['negotiated'], case['scopes'],
                                                 case['approved'], case['selection'], case['rows']))
            self.assertEqual(got, (case['error'], case['expect']), i)

    def test_preview(self):
        for case in self.v['preview']:
            got = run(lambda: msp.preview_records(self.c, case['kind'], case['binding'], case['response'],
                                                  case['links'].get))
            self.assertEqual(got, (case['error'], case['expect']), case['name'])

    def test_apply(self):
        for case in self.v['apply']:
            writes = []
            got = run(lambda: msp.apply_record(self.c, case['kind'], case['binding'], case['response'],
                                               case['links'].get, case['decision'],
                                               lambda a, row, t, f: writes.append([a, row['id'], t, f])))
            self.assertEqual(got, (case['error'], case['expect']), case['name'])
            self.assertEqual(writes, case['writes'], case['name'])


class MspProperties(unittest.TestCase):
    def setUp(self):
        self.c = load_catalog(CATALOG)
        with open(os.path.join(DIR, 'msp-contracts.json'), encoding='utf-8') as f:
            self.v = json.load(f)

    def test_unapproved_members_never_leave(self):
        for case in self.v['export']:
            if case['error'] is None:
                allowed = set(case['approved']) | {'id', 'revision', 'customer', 'name', 'display_name'}
                for row in next(v for k, v in case['expect'].items() if isinstance(v, list) and k != 'fields'):
                    self.assertLessEqual(set(row), allowed)

    def test_previews_never_match_by_name(self):
        # A new row stays new whatever local record shares its name: links come only from lookup(key).
        case = next(c for c in self.v['preview'] if c['name'] == 'new site under a linked company')
        plan = msp.preview_records(self.c, case['kind'], case['binding'], case['response'], case['links'].get)
        self.assertEqual([r['action'] for r in plan], ['new'])
        self.assertIsNone(plan[0]['local_id'])

    def test_previews_are_scoped_to_owner_and_connection(self):
        case = next(c for c in self.v['preview'] if c['name'] == 'site update, no local edit')
        for field in ('owner_id', 'connection_id', 'peer_installation'):
            b = dict(case['binding'], **{field: 'other'})
            plan = msp.preview_records(self.c, case['kind'], b, case['response'], case['links'].get)
            self.assertEqual(plan[0]['action'], 'needs_parent', field)
        for b in (dict(case['binding'], active=False), dict(case['binding'], owner_id='')):
            with self.assertRaises(ConnectError):
                msp.preview_records(self.c, case['kind'], b, case['response'], case['links'].get)

    def test_inventory_examples_select_cleanly(self):
        path = os.path.join(CATALOG, 'examples', 'msp-endpoint-inventory-1', 'valid', '01-full.json')
        with open(path, encoding='utf-8') as f:
            data = json.load(f)['envelope']['data']
        schema = self.c.schemas['msp.endpoint.inventory-1']
        optional = sorted(set(schema['properties']) - set(schema['required']))
        self.assertEqual(msp.select_fields(self.c, 'msp.endpoint.inventory-1', data, optional), data)
        without = [f for f in optional if f not in msp.SENSITIVE_FIELDS['msp.endpoint.inventory-1']]
        out = msp.select_fields(self.c, 'msp.endpoint.inventory-1', data, without)
        self.assertNotIn('last_user', out)
        self.assertNotIn('network', out)


if __name__ == '__main__':
    unittest.main()
