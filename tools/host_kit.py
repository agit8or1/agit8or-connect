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
from agit8or_connect.msp import RESOURCES

PIN = '96b20d8855968086768561a21dd51f3b56c8198b357dec6b3c79cd2250e6800a'
HUB = 'clientst0r'
MSP_RESOURCES = {kind: (ext, scope) for kind, (ext, scope, *_) in RESOURCES.items()}
SDK = {'clientst0r': 'python', 'opnmgr': 'php', 'rem0te': 'typescript', 'st0r': 'typescript'}


def export(app, out):
    catalog = verify_release(str(ROOT / 'catalog'), pinned_manifest_sha256=PIN)
    peers = sorted(set(SDK) - {HUB}) if app == HUB else [HUB]
    extensions = {p['extension']['name']: [p['extension']['version']] for p in catalog.profiles.values()
                  if HUB in p['applications'] and app in p['applications']}
    versions = {name: values[0] for name, values in extensions.items()}
    extensions['customer-directory'] = [1]
    for name, _ in MSP_RESOURCES.values():
        extensions[name] = [1]
    resources = {kind: dict(enabled=False, fields=[], shared_ids=[], scope=scope)
                 for kind, (_, scope) in MSP_RESOURCES.items()}
    config = dict(app=app, directory=dict(enabled=False, shared_ids=[], scope='customers:discover'),
                  msp_resources=resources,
                  hub=HUB, role='hub' if app == HUB else 'spoke',
                  enabled=False, grants=[], connections=[], catalog_sha256=PIN,
                  allowed_peers=peers, candidate_extensions=extensions,
                  candidate_routes={peer: routes(catalog, app, peer, versions) for peer in peers})
    sdk = SDK[app]
    sources, suffix, metadata = {
        'python': ('agit8or_connect', '*.py', 'pyproject.toml'),
        'typescript': ('src', '*.ts', 'package.json'),
        'php': ('src', '*.php', 'composer.json'),
    }[sdk]
    paths = [ROOT / 'AGENTS.md', ROOT / 'docs/SECURE_SDK_UPDATES.md', ROOT / 'docs/INTEGRATION_CHECKLIST.md',
             ROOT / 'docs/CLAUDE_INTEGRATION_GUIDE.md', ROOT / 'LICENSE', ROOT / 'docs/HOST_SYNC.md',
             ROOT / 'docs/CUSTOMER_DIRECTORY.md', ROOT / 'docs/profiles/MSP_INTEROP.md',
             ROOT / 'docs/profiles/MSP_SHARED_CONTRACTS.md',
             ROOT / 'docs/QUICK_CONNECT_SPECIFICATION.md', ROOT / 'docs/PRODUCTION_READINESS.md', ROOT / 'integration/sync.sql',
             ROOT / sdk / metadata, ROOT / sdk / 'README.md']
    if sdk == 'typescript':
        paths.append(ROOT / sdk / 'build.mjs')
    if sdk in ('typescript', 'python'):
        paths.append(ROOT / sdk / 'LICENSE')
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
