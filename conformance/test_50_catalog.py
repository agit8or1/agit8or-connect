"""The application catalog and the opnmgr-clientst0r/1 contract fixtures.

- tools/build_catalog.py --check passes: schemas, consistency, public-data guard, manifest current.
- Every fixture envelope is a valid agit8or-connect/1 event envelope (schemas/EventEnvelope.schema.json): profile
  events use the existing envelope unchanged; only `data` is profile-specific.
"""
import glob
import json
import os
import subprocess
import sys
import unittest

from _support import ROOT, load_schema, schema_errors

EXAMPLES = os.path.join(ROOT, 'catalog', 'examples', '*')


class CatalogChecks(unittest.TestCase):
    def test_build_catalog_check(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, 'tools', 'build_catalog.py'), '--check'],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_fixture_envelopes_are_protocol_envelopes(self):
        schema = load_schema('EventEnvelope')
        files = sorted(glob.glob(os.path.join(EXAMPLES, '*', '*.json')))
        self.assertTrue(files)
        for f in files:
            with open(f, encoding='utf-8') as fh:
                env = json.load(fh)['envelope']
            self.assertEqual(schema_errors(schema, env), [], os.path.basename(f))
            self.assertLessEqual(len(json.dumps(env).encode()), 1 << 20)



class OpenApiExtensionsMatchCatalog(unittest.TestCase):
    """Every extension operation in openapi/openapi.yaml names its extension and carries, for each scope it
    requires, the status the catalog gives that scope (planned until host implementations exist)."""

    def test_extension_operations(self):
        try:
            import yaml
        except ImportError:
            self.skipTest('PyYAML not installed (CI installs it)')
        with open(os.path.join(ROOT, 'openapi', 'openapi.yaml'), encoding='utf-8') as f:
            doc = yaml.safe_load(f)
        status = {}
        for f in glob.glob(os.path.join(ROOT, 'catalog', 'applications', '*.json')):
            with open(f, encoding='utf-8') as fh:
                for entry in json.load(fh).get('connect', {}).get('scopes', []):
                    status.setdefault(entry['scope'], set()).add(entry.get('status'))
        expected = {'/connect/v1/customer-directory': ('customer-directory/1', {'customers:discover'}),
                    '/connect/v1/companies': ('msp-company/1', {'companies:read', 'customers:discover'}),
                    '/connect/v1/sites': ('msp-site/1', {'sites:read', 'customers:discover'}),
                    '/connect/v1/contacts': ('msp-contact/1', {'contacts:read', 'customers:discover'})}
        found = {}
        for path, item in doc['paths'].items():
            for method, op in item.items():
                if 'x-extension' not in op:
                    continue
                self.assertEqual(method, 'get', path)
                self.assertIn('extensions', op['tags'], path)
                (req,) = op['security']
                found[path] = (op['x-extension'], set(req['dpop']))
                for scope in req['dpop']:
                    self.assertEqual(status.get(scope), {op['x-status']}, (path, scope))
                self.assertIn('NoStore', op['responses']['200']['headers']['Cache-Control']['$ref'])
        self.assertEqual(found, expected)
        for name in ('CustomerDirectory', 'MspCompanyList', 'MspSiteList', 'MspContactList'):
            self.assertEqual(doc['components']['schemas'][name]['x-status'], 'planned', name)


if __name__ == '__main__':
    unittest.main()
