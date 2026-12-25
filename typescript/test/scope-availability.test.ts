import assert from 'node:assert/strict';
import test from 'node:test';
import { Catalog } from '../src/server.ts';
import { ElevatedGrantPolicy, MemoryGrantApprovalStore } from '../src/approvals.ts';

test('scope authorization fallback never retains unavailable or unknown permissions', () => {
  const now = 1800000000;
  const catalog = new Catalog([
    { name: 'customers:read', description: 'Read customers', risk: 'read' },
    { name: 'customers:write', description: 'Write customers', risk: 'write', available: false },
    { name: 'backup:read', description: 'Read backups', risk: 'read', available: false },
    { name: 'agents:run', description: 'Run actions', risk: 'high_risk' },
  ]);
  const policy = new ElevatedGrantPolicy(new MemoryGrantApprovalStore(), catalog, { clock: () => now });
  const connection = 'connection', fingerprint = 'fingerprint';
  const read = 'customers:read', write = 'customers:write', backup = 'backup:read', run = 'agents:run';
  assert.deepEqual(policy.authorizedScopes(connection, fingerprint, [write, backup]), []);
  assert.deepEqual(policy.authorizedScopes(connection, fingerprint, [write, read, backup, 'unknown:read', run, read]), [read]);
  assert.equal(policy.isAuthorized(connection, fingerprint, [read, write]), false);
  const grant = policy.propose({ connectionId: connection, fingerprint, scopes: [read, run],
    proposer: { adminId: 'first', reauthenticatedAt: now } });
  policy.approve(grant, { adminId: 'second', reauthenticatedAt: now }, fingerprint);
  assert.deepEqual(policy.authorizedScopes(connection, fingerprint, [run, read]), [run, read]);
  assert.deepEqual(policy.authorizedScopes(connection, fingerprint, [run, write, read]), [read]);
  catalog.byName.set(run, { name: run, description: 'Withdrawn', risk: 'high_risk', available: false });
  assert.deepEqual(policy.authorizedScopes(connection, fingerprint, [run, read]), [read]);
  catalog.byName.set(read, { name: read, description: 'Withdrawn', risk: 'read', available: false });
  assert.deepEqual(policy.authorizedScopes(connection, fingerprint, [run, read]), []);
});
