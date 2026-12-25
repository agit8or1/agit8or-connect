#!/usr/bin/env python3
"""Validate, hash, sign and verify the application catalog (catalog/, docs/catalog/CATALOG.md).

  python tools/build_catalog.py --check                     validate + public-data scan + manifest current (CI)
  python tools/build_catalog.py --write-manifest 1.0.0      regenerate catalog/manifest.json for a release
  python tools/build_catalog.py --sign KEY.pem              write catalog/manifest.sig.json (release workflow)
  python tools/build_catalog.py --verify --trusted-key B64  verify a release as a host would
  python tools/build_catalog.py --generate-key OUT.pem      new release key; prints the public key to pin

The signing key never lives in this repository. Hosts pin the PUBLIC key (or the manifest digest of the release
they bundle) in their own code or configuration.
"""
import argparse
import json
import os
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
sys.path.insert(0, os.path.join(ROOT, 'python'))

from agit8or_connect import catalog as cat  # noqa: E402
from agit8or_connect.keys import generate_private_key, private_key_from_pem, private_key_to_pem  # noqa: E402

CATALOG = os.path.join(ROOT, 'catalog')


def _dump(obj) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + '\n'


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--write-manifest', metavar='VERSION')
    ap.add_argument('--sign', metavar='KEY_PEM')
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--trusted-key', action='append', default=[], metavar='RAW_B64URL')
    ap.add_argument('--pinned-digest')
    ap.add_argument('--generate-key', metavar='OUT_PEM')
    a = ap.parse_args(argv)
    try:
        if a.generate_key:
            if os.path.exists(a.generate_key):
                print(f'refusing to overwrite {a.generate_key}', file=sys.stderr)
                return 2
            key = generate_private_key()
            fd = os.open(a.generate_key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as f:
                f.write(private_key_to_pem(key))
            print('public key (pin this in hosts):', cat.raw_b64url(key))
            print('key id:', cat.thumbprint(key))
            return 0
        if a.write_manifest:
            m = cat.build_manifest(CATALOG, a.write_manifest)
            with open(os.path.join(CATALOG, cat.MANIFEST), 'w', encoding='utf-8') as f:
                f.write(_dump(m))
            print(f'manifest {a.write_manifest}: {len(m["files"])} files, digest {cat.manifest_digest(m)}')
        if a.sign:
            with open(a.sign, encoding='utf-8') as f:
                key = private_key_from_pem(f.read())
            with open(os.path.join(CATALOG, cat.MANIFEST), encoding='utf-8') as f:
                m = json.load(f)
            with open(os.path.join(CATALOG, cat.SIGNATURE), 'w', encoding='utf-8') as f:
                f.write(_dump(cat.sign_manifest(m, key)))
            print('signed by', cat.thumbprint(key))
        if a.verify:
            keys = [cat.public_key_from_raw_b64url(k) for k in a.trusted_key]
            c = cat.verify_release(CATALOG, trusted_keys=keys, pinned_manifest_sha256=a.pinned_digest)
            print(f'verified catalog {c.version}: {len(c.applications)} applications, {len(c.profiles)} profiles')
        if a.check:
            c = cat.load_catalog(CATALOG)
            problems = cat.sensitive_findings(CATALOG)
            mpath = os.path.join(CATALOG, cat.MANIFEST)
            with open(mpath, encoding='utf-8') as f:
                m = json.load(f)
            fresh = cat.build_manifest(CATALOG, m['catalog_version'])
            if fresh != m:
                problems.append('catalog/manifest.json is stale: run tools/build_catalog.py --write-manifest '
                                f'<next version> (currently {m["catalog_version"]})')
            if problems:
                print('\n'.join(problems), file=sys.stderr)
                return 1
            print(f'catalog {m["catalog_version"]} OK: {len(c.applications)} applications, {len(c.profiles)} profiles, '
                  f'digest {cat.manifest_digest(m)}')
        return 0
    except cat.CatalogError as e:
        print(str(e), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
