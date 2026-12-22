"""Export a disabled source kit for one host from a reviewed checkout. No network access."""
import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'python'))
from agit8or_connect.catalog import verify_release
from agit8or_connect.sync import routes

PIN = '65c6e144ff810580d04ec94eb6345511edc713ac42e23bb664f4f7cf1caca2d1'
SDK = {'clientst0r': 'python', 'opnmgr': 'php', 'rem0te': 'typescript', 'st0r': 'typescript'}


def export(app, out):
    catalog = verify_release(str(ROOT / 'catalog'), pinned_manifest_sha256=PIN)
    versions = {p['extension']['name']: p['extension']['version'] for p in catalog.profiles.values()}
    config = dict(app=app, enabled=False, grants=[], connections=[], catalog_sha256=PIN,
                  candidate_routes={peer: routes(catalog, app, peer, versions) for peer in SDK if peer != app})
    sdk = SDK[app]
    sources, suffix, metadata = {
        'python': ('agit8or_connect', '*.py', 'pyproject.toml'),
        'typescript': ('src', '*.ts', 'package.json'),
        'php': ('src', '*.php', 'composer.json'),
    }[sdk]
    paths = [ROOT / 'LICENSE', ROOT / 'docs/HOST_SYNC.md', ROOT / 'docs/profiles/MSP_INTEROP.md',
             ROOT / 'docs/QUICK_CONNECT_SPECIFICATION.md', ROOT / 'docs/PRODUCTION_READINESS.md', ROOT / 'integration/sync.sql',
             ROOT / sdk / metadata, ROOT / sdk / 'README.md']
    paths.extend((ROOT / sdk / sources).rglob(suffix))
    paths.extend((ROOT / 'catalog').rglob('*.json'))
    out.mkdir(parents=True, exist_ok=False)
    for path in paths:
        target = out / path.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
    verify_release(str(out / 'catalog'), pinned_manifest_sha256=PIN)
    (out / 'host.json').write_text(json.dumps(config, indent=2, sort_keys=True) + '\n')
    hashes = {str(path.relative_to(out).as_posix()): hashlib.sha256(path.read_bytes()).hexdigest()
              for path in out.rglob('*') if path.is_file()}
    (out / 'SHA256SUMS.json').write_text(json.dumps(hashes, indent=2, sort_keys=True) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', required=True, choices=sorted(SDK))
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    export(args.app, args.output)
