"""Optional offline tests. Pass a directory containing trusted Git checkouts of all four hosts.

Executes selected code from their HEADs in a temporary fixture directory. No installed services or
application credentials are used. Requires node >=22.18, jsonschema and the Python SDK dependencies.
"""
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import jsonschema

ROOT = Path(__file__).resolve().parents[1]


def run(*args, cwd=ROOT, data=None):
    return subprocess.run(args, cwd=cwd, input=data, stdout=subprocess.PIPE, check=True, timeout=60).stdout


def copy_module(repo, path, target):
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(run('git', 'show', 'HEAD:' + path, cwd=repo))


def check_php(repo):
    folder = 'lib/agit8or-connect/src'
    files = run('git', 'ls-tree', '-r', '--name-only', 'HEAD:' + folder, cwd=repo).decode().splitlines()
    expected = sorted(str(p.relative_to(ROOT / 'php/src')) for p in (ROOT / 'php/src').rglob('*.php'))
    for new in ('Sync.php', 'Directory.php'):
        if new not in files and new in expected:
            print('OPNMGR pin refresh pending for ' + new)
            expected.remove(new)
    if not expected or sorted(f for f in files if f.endswith('.php')) != expected:
        raise ValueError('OPNMGR PHP SDK file list differs')
    for name in expected:
        if run('git', 'show', 'HEAD:' + folder + '/' + name, cwd=repo) != (ROOT / 'php/src' / name).read_bytes():
            raise ValueError(f'OPNMGR PHP SDK differs at {name}')
    print(f'OPNMGR matches {len(expected)} vendored PHP SDK source files')


def check_client(repo, work):
    for module in ('__init__', 'errors', 'keys', 'canonical', 'webhooks'):
        path = 'agit8or_connect/' + module + '.py'
        copy_module(repo, path, work / path)
    result = run(sys.executable, '-I', '-c', """
import json, sys, uuid
from pathlib import Path
sys.path.insert(0, str(Path.cwd()))
from agit8or_connect import keys, webhooks
key = keys.generate_private_key()
events = []
for path in sorted(Path(sys.argv[1]).glob('*/valid/*.json')):
    env = json.loads(path.read_text())['envelope']
    body = webhooks.body_of(env)
    conn, receiver = str(uuid.uuid4()), str(uuid.uuid4())
    headers = webhooks.sign(key, connection_id=conn, event_id=env['id'], sender=env['sender'],
                            receiver=receiver, body=body)
    events.append(dict(profile='/'.join(path.parents[1].name.rsplit('-', 1)), body=body.decode(),
                       headers=headers, sender=env['sender'], receiver=receiver, connectionId=conn))
print(json.dumps(dict(events=events, jwk=keys.public_jwk(key))))
""", str(ROOT / 'catalog/examples'), cwd=work)
    packet = run('node', 'conformance/profile_worker.ts', data=result)
    run(sys.executable, '-I', '-c', """
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path.cwd()))
from agit8or_connect import keys, webhooks
packet = json.load(sys.stdin)
for e in packet['events']:
    webhooks.verify(e['headers'], e['body'].encode(), keys.keyring([packet['jwk']]),
                    sender=e['sender'], receiver=e['receiver'], connection_id=e['connectionId'])
""", cwd=work, data=packet)
    print(f"ClientSt0r and TypeScript exchanged {len(json.loads(packet)['events'])} signed fixtures")


def check_backups(st0r, remote, work):
    copy_module(st0r, 'backend/src/services/urbackupDb.ts', work / 'services/urbackupDb.ts')
    for module, source in {
        'config/urbackupDb': 'export const getUrBackupDb = () => globalThis.fixture, openUrBackupDbReadWrite = null;',
        'config/database': 'export const pool = null;',
        'utils/logger': 'export const logger = console;',
        'utils/privileged': 'export const runHelper = null;',
    }.items():
        path = work / (module + '.js')
        path.parent.mkdir(exist_ok=True)
        path.write_text(source)
    (work / 'package.json').write_text('{"type":"module"}')
    data = run('node', '--input-type=module', '-e', """
import { DatabaseSync } from 'node:sqlite';
import { UrBackupDbService } from './services/urbackupDb.ts';
const { st0rBackupFeed } = await import(process.argv[1]);
const db = new DatabaseSync(':memory:');
globalThis.fixture = { all: (sql,...args) => db.prepare(sql).all(...args) };
db.exec(`
  CREATE TABLE backups (id,clientid,backuptime,incremental,path,complete,running,size_bytes,done,
    archived,resumed,delete_pending);
  CREATE TABLE backup_images (id,clientid,backuptime,incremental,incremental_ref,path,complete,running,
    size_bytes,version,letter,archived,delete_pending);
  INSERT INTO backups VALUES (2,17,'2026-01-01',0,'file',1,0,100,1,0,0,0),
    (3,18,'2026-01-01',0,'other',1,0,100,1,0,0,0);
  INSERT INTO backup_images VALUES (2,17,'2026-01-02',0,0,'package.json',1,0,100,1,'C',0,0),
    (3,17,'2026-01-02',0,0,'absent',1,0,0,1,'C',0,0);
`);
const svc = new UrBackupDbService();
const mapping = { serverId:'demo',clientId:17,assetName:'FS01' };
const snapshot = { ...mapping, file:await svc.getFileBackups(17), image:await svc.getImageBackups(17) };
process.stdout.write(JSON.stringify(st0rBackupFeed(mapping,snapshot)));
db.close();
""", (ROOT / 'typescript/src/st0r-feed.ts').as_uri(), cwd=work)
    feed = json.loads(data)
    schema = json.loads(run('git', 'show', 'HEAD:docs/st0r-push-contract.schema.json', cwd=remote))
    jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker()).validate(feed)
    points = feed['assets'][0]['recoveryPoints']
    if [p['externalId'] for p in points] != ['urb:demo:17:image:2', 'urb:demo:17:file:2']:
        raise ValueError('unexpected backup points or order')
    print('St0r SQLite reader to rem0te v1 schema passed with file and image recovery points')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('checkouts', type=Path)
    base = parser.parse_args().checkouts.resolve()
    for repo in ('clientst0r', 'OPNMGR', 'St0r', 'rem0te'):
        print(repo, run('git', 'rev-parse', 'HEAD', cwd=base / repo).decode().strip())
    with tempfile.TemporaryDirectory() as temp:
        check_php(base / 'OPNMGR')
        check_client(base / 'clientst0r', Path(temp))
        check_backups(base / 'St0r', base / 'rem0te', Path(temp))
