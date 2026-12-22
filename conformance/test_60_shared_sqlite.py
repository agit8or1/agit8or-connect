"""Exercise shared storage across a real Python → Node → Python process boundary."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from _support import TYPESCRIPT
from agit8or_connect import audit, keys
from agit8or_connect.sources import SourcePolicy, SourceRule
from agit8or_connect.storage import SqlAuditLog, SqliteBackend, SqlEventQueue, SqlSourcePolicyStore

WORKER = """
import assert from 'node:assert/strict';
import { SqliteAuditLog, generatePrivateKey, publicJwk, auditExport } from './src/index.ts';
import { SqliteDatabase, SqliteEventQueue, SqliteSourcePolicyStore, SourcePolicy } from './src/index.ts';
const db = new SqliteDatabase(process.argv[1]);
db.migrate();
const policies = new SqliteSourcePolicyStore(db);
const policy = policies.get();
assert.equal(policy.evaluate('203.0.113.9',{route:'token',connectionId:'c'}).allowed,true);
policies.put(new SourcePolicy(2,[...policy.rules,{net:'203.0.113.9/32',connection_id:'c',action:'deny'}]),1);
const queue = new SqliteEventQueue(db,{clock:()=>110});
assert.deepEqual(queue.claim('c','node'),[]);
const body = Buffer.from('{"label":"café"}');
assert.equal(queue.enqueue({event_id:'two',connection_id:'c',event_type:'demo',tenant:'t',body}),2);
const log = new SqliteAuditLog(db);
const {record} = log.append({op:'connection.approved',password:'example',nested:[{token:'example'}]});
assert.deepEqual(record,log.entries()[0].record);
const key = generatePrivateKey();
const cp = log.checkpoint(key,'test');
console.log(JSON.stringify({jwk:publicJwk(key),bundle:auditExport(log.entries(),cp.jws,key,'test')}));
db.close();
"""


class SharedDatabase(unittest.TestCase):
    def test_shared_policy_and_outbox(self):
        node = shutil.which('node')
        if not node:
            if os.environ.get('CONFORMANCE_REQUIRE_NODE') == '1':
                self.fail('node required')
            self.skipTest('node not installed')
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'shared.db')
            db = SqliteBackend(path)
            db.migrate()
            policies = SqlSourcePolicyStore(db)
            policies.put(SourcePolicy(1, [
                SourceRule('203.0.113.9/32', connection_id='c', note='café'),
                SourceRule('203.0.113.0/24', layer='installation'),
            ]), expected_version=None)
            now = 100
            queue = SqlEventQueue(db, clock=lambda: now)
            queue.enqueue(event_id='one', connection_id='c', event_type='demo', tenant='t', body=b'{}')
            self.assertEqual(len(queue.claim('c', 'first')), 1)
            log = SqlAuditLog(db)
            log.append({'op': 'connection.approved', 'password': 'example', 'nested': [{'token': 'example'}]})
            worker = subprocess.run([node, '--input-type=module', '-e', WORKER, path], cwd=TYPESCRIPT,
                                    check=True, timeout=30, stdout=subprocess.PIPE)
            result = json.loads(worker.stdout)
            self.assertEqual(log.entries(), result['bundle']['entries'])
            self.assertEqual(log.checkpoints()[0]['jws'], result['bundle']['checkpoint'])
            verified = audit.verify_export(result['bundle'], keys.public_key_from_jwk(result['jwk']), issuer='test')
            self.assertEqual(verified['count'], 2)
            self.assertEqual(policies.get().version, 2)
            self.assertFalse(policies.get().evaluate('203.0.113.9', route='token', connection_id='c').allowed)
            now = 160
            rows = queue.claim('c', 'second')
            self.assertEqual([r['event_id'] for r in rows], ['one', 'two'])
            self.assertEqual(rows[1]['body'], '{"label":"café"}'.encode())
