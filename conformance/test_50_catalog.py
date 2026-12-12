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

EXAMPLES = os.path.join(ROOT, 'catalog', 'examples', 'opnmgr-clientst0r-1')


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


if __name__ == '__main__':
    unittest.main()
