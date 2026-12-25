// P1 helpers: trusted proxy, dpop-nonce/1, actor/1, audit export verification (vectors shared with Python).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import * as c from '../src/index.ts';

const DIR = process.env.AGIT8OR_CONNECT_VECTORS ?? join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'test-vectors');
const load = (n: string) => JSON.parse(readFileSync(join(DIR, n), 'utf8'));
const code = (fn: () => unknown) => { try { fn(); return 'ok'; } catch (e) { return (e as c.ConnectError).code ?? String(e); } };

test('trusted proxy: headers only from trusted peers, right to left, refusals', () => {
  const r = new c.TrustedProxyResolver(['10.0.0.0/24']);
  assert.equal(r.resolve('203.0.113.9', { 'X-Forwarded-For': '198.51.100.1' }), '203.0.113.9');
  assert.equal(r.resolve('10.0.0.5', { 'x-forwarded-for': '198.51.100.66, 203.0.113.5, 10.0.0.7' }), '203.0.113.5');
  assert.equal(r.resolve('::ffff:10.0.0.5', { 'X-Forwarded-For': '[2001:db8::1]:443' }), '2001:db8::1');
  for (const h of [{}, { 'X-Forwarded-For': '' }, { 'X-Forwarded-For': 'example.test' }, { 'X-Forwarded-For': '10.0.0.9' },
    { 'X-Forwarded-For': Array(9).fill('203.0.113.1').join(',') }, { 'X-Forwarded-For': 'fe80::1%eth0' }]) {
    assert.equal(code(() => r.resolve('10.0.0.5', h)), 'source_unresolved', JSON.stringify(h));
  }
  const f = new c.TrustedProxyResolver(['10.0.0.0/24'], 'forwarded');
  assert.equal(f.resolve('10.0.0.5', { Forwarded: 'for=198.51.100.66, for="[2001:db8::5]";proto=https' }), '2001:db8::5');
  assert.throws(() => new c.TrustedProxyResolver(['0.0.0.0/0']));
});

test('dpop-nonce/1 and actor/1 vectors', () => {
  const v = load('extensions.json');
  const n = v.dpop_nonce;
  const iss = new c.NonceIssuer(Buffer.from(n.secret_hex, 'hex'), { clock: () => n.now });
  assert.equal(iss.issue(n.context), n.nonce);
  assert.equal(iss.valid(n.nonce, n.wrong_context), false);
  assert.equal(new c.NonceIssuer(Buffer.from(n.secret_hex, 'hex'), { clock: () => n.valid_until_exclusive }).valid(n.nonce, n.context), false);
  const r = c.verifyDpopProof(n.proof, { method: n.proof_method, url: n.proof_url, replay: new c.MemoryReplayStore(), now: n.now, nonceCheck: (x) => iss.check(x, n.context) });
  assert.equal(r.jkt, v.keys.A.thumbprint);
  const stale = new c.NonceIssuer(Buffer.alloc(32, 9), { clock: () => n.now });
  assert.equal(code(() => c.verifyDpopProof(n.proof, { method: n.proof_method, url: n.proof_url, replay: new c.MemoryReplayStore(), now: n.now, nonceCheck: (x) => stale.check(x, n.context) })), 'use_dpop_nonce');
  const b = c.privateKeyFromSeed(Buffer.from(v.keys.B.seed_hex, 'hex'));
  const claims = c.verifyAccessToken(v.actor.access_token, new Map([[c.thumbprint(b), c.publicKeyFromJwk(c.publicJwk(b))]]), { issuer: v.actor.issuer, now: v.actor.now });
  assert.equal(c.actorOf(claims, { actor: 1 }), v.actor.actor);
  assert.equal(code(() => c.actorOf(claims, {})), 'invalid_token', 'not negotiated');
  for (const bad of v.actor.invalid_actors) assert.equal(code(() => c.validateActor(bad)), 'invalid_actor');
  const proof = c.buildDpopProof(b, 'GET', 'https://x.example.test/a', { nonce: n.nonce, now: n.now });
  assert.equal((c.unverifiedPayload(proof) as any).nonce, n.nonce);
});

test('audit checkpoint vectors', () => {
  const v = load('audit-checkpoint.json');
  const key = c.publicKeyFromJwk(v.key.public_jwk);
  assert.deepEqual(c.verifyAuditExport(v.export, key, 'inst-audit'), { ...v.head, count: 3 });
  for (const neg of v.negative) {
    const b = { ...v.export, entries: neg.entries ?? v.export.entries };
    assert.equal(code(() => c.verifyAuditExport(b, key, 'inst-audit', neg.known_checkpoints ?? [])), neg.error, neg.case);
  }
  assert.equal(code(() => c.verifyAuditExport(v.export, c.publicKeyFromJwk(c.publicJwk(c.generatePrivateKey())), 'inst-audit')), 'audit_invalid');
  assert.equal(code(() => c.verifyAuditExport(v.export, key, 'other')), 'audit_invalid');
});

test('checkpoint signing matches the published Python vector byte for byte', () => {
  const v = load('audit-checkpoint.json');
  const key = c.privateKeyFromSeed(Buffer.from(v.key.seed_hex,'hex'));
  const iat = c.unverifiedPayload(v.export.checkpoint).iat as number;
  assert.equal(c.signCheckpoint(key,'inst-audit',v.head,iat),v.export.checkpoint);
  assert.throws(() => c.signCheckpoint(key,'inst-audit',{...v.head,seq:0}));
});

test('SQLite redaction, checkpoint and export including a retained anchor', t => {
  const db = new c.SqliteDatabase(':memory:');
  t.after(() => db.close());
  db.migrate();
  const log = new c.SqliteAuditLog(db);
  const key = c.generatePrivateKey();
  assert.throws(() => log.checkpoint(key,'i'),{code:'audit_invalid'});
  const first = log.append({ op:'test', password:'example', detail:[{authorization:'Bearer example'}],
    code:'12345-12345', values:['-----BEGIN EXAMPLE','x'.repeat(55)], status_code:201, hash:'a'.repeat(64) });
  assert.equal(JSON.stringify(first.record).includes('example'),false);
  const rec = first.record as Record<string,unknown>;
  assert.equal(rec.hash,'a'.repeat(64));
  assert.equal(rec.status_code,201);
  assert.equal((JSON.stringify(rec).match(/redacted:/g) ?? []).length,5);
  const cp = log.checkpoint(key,'i');
  log.append({ op:'next' });
  const last = log.checkpoint(key,'i');
  assert.deepEqual(log.checkpoints(),[cp,last]);
  assert.equal(log.head()?.hash,last.hash);
  assert.equal(c.auditExport(log.entries(1),last.jws,key,'i',[cp]).start_seq,2);
  assert.throws(() => c.auditExport(log.entries(),last.jws,key,'i',[{...cp,hash:c.GENESIS}]));
  db.db.exec("UPDATE connect_audit SET record='{}' WHERE seq=1");
  assert.throws(() => c.auditExport(log.entries(),last.jws,key,'i'),{code:'audit_invalid'});
});

test('async DPoP verification waits for committed replay reservation and rolls back on error', async () => {
  const calls: string[] = [];
  let inserted = true, error = false;
  const db = new c.PostgresDatabase({ async connect() { return {
    async query(sql: string) {
      calls.push(sql.split(' ')[0]);
      if (sql.startsWith('INSERT') && error) throw new Error('private database error');
      return { rows:[],rowCount:inserted ? 1 : 0 };
    },
    release() { calls.push('release'); }
  }; } });
  const replay = new c.PostgresReplayStore(db);
  const url = 'https://example.test/api';
  const proof = c.buildDpopProof(c.generatePrivateKey(),'GET',url);
  const verify = () => replay.verifyDpopProof(proof,{method:'GET',url});
  await assert.rejects(replay.verifyDpopProof(proof,{method:'POST',url}));
  assert.equal(calls.length,0);
  assert.ok((await verify()).jkt);
  assert.deepEqual(calls.splice(0),['BEGIN','INSERT','COMMIT','release']);
  inserted = false;
  await assert.rejects(verify(),{code:'replayed'});
  error = true;
  await assert.rejects(verify(),{code:'replay_store_unavailable',status:503});
  assert.deepEqual(calls.slice(-2),['ROLLBACK','release']);
});
