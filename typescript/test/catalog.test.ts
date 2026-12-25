// Application catalog and opnmgr-clientst0r/1 fixtures from TypeScript; manifest digest identical to Python and PHP.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, cpSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { sign as edSign } from 'node:crypto';
import * as c from '../src/index.ts';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..', 'catalog');
const P = 'opnmgr-clientst0r/1';
const code = (fn: () => unknown) => { try { fn(); return 'valid'; } catch (e) { return (e as c.ConnectError).code; } };
const fixtures = (kind: string) => readdirSync(join(ROOT, 'examples', 'opnmgr-clientst0r-1', kind)).sort()
  .map((f) => [f, JSON.parse(readFileSync(join(ROOT, 'examples', 'opnmgr-clientst0r-1', kind, f), 'utf8'))] as const);

test('catalog loads and the pinned digest verifies', () => {
  const cat = c.loadCatalog(ROOT);
  for (const a of ['clientst0r', 'opnmgr', 'rem0te', 'office-unbound', 'depl0y', 'st0r', 'm0nitor']) assert.ok(cat.applications[a], a);
  assert.equal(cat.application('OPNManager')?.id, 'opnmgr');
  const m = JSON.parse(readFileSync(join(ROOT, 'manifest.json'), 'utf8'));
  assert.equal(c.verifyCatalogRelease(ROOT, { pinnedManifestSha256: c.manifestDigest(m) }).version, m.catalog_version);
  assert.equal(code(() => c.verifyCatalogRelease(ROOT)), 'catalog_untrusted');
  assert.equal(code(() => c.verifyCatalogRelease(ROOT, { pinnedManifestSha256: '0'.repeat(64) })), 'catalog_digest_mismatch');
});

test('contract fixtures: sender strict, receiver drops unknown members', () => {
  const cat = c.loadCatalog(ROOT);
  for (const [f, doc] of fixtures('valid')) {
    assert.deepEqual(cat.validateEventData(P, doc.envelope.type, doc.envelope.data), [], f);
    assert.deepEqual(cat.receiveEventData(P, doc.envelope.type, doc.envelope.data), { data: doc.envelope.data, errors: [] }, f);
  }
  for (const [f, doc] of fixtures('invalid')) {
    assert.ok(cat.validateEventData(P, doc.envelope.type, doc.envelope.data).length > 0, f);
    const r = cat.receiveEventData(P, doc.envelope.type, doc.envelope.data);
    if (doc.receiver_outcome === 'refused') assert.ok(r.errors.length > 0, f);
    else { assert.deepEqual(r.errors, [], f); assert.ok(!JSON.stringify(r.data).includes('psk') && !JSON.stringify(r.data).includes('private_note'), f); }
  }
});

test('msp-* fixtures: sender strict, receiver drops unknown members', () => {
  const cat = c.loadCatalog(ROOT);
  for (const pid of ['msp-asset/1', 'msp-ticket-sync/1', 'msp-endpoint-inventory/1']) {
    const dir = join(ROOT, 'examples', pid.replace('/', '-'));
    for (const kind of ['valid', 'invalid']) {
      const files = readdirSync(join(dir, kind)).sort();
      assert.ok(files.length, `${pid} ${kind}`);
      for (const f of files) {
        const doc = JSON.parse(readFileSync(join(dir, kind, f), 'utf8'));
        const env = doc.envelope;
        const sent = cat.validateEventData(pid, env.type, env.data);
        const r = cat.receiveEventData(pid, env.type, env.data);
        if (kind === 'valid') {
          assert.deepEqual(sent, [], f);
          assert.deepEqual(r, { data: env.data, errors: [] }, f);
        } else {
          assert.ok(sent.length > 0, f);
          if (doc.receiver_outcome === 'refused') assert.ok(r.errors.length > 0, f);
          else { assert.deepEqual(r.errors, [], f); assert.ok(!JSON.stringify(r.data).includes(doc.dropped), f); }
        }
      }
    }
  }
});

test('signed release, tampering, rollback and capability review', () => {
  const dir = mkdtempSync(join(tmpdir(), 'a8c-cat-'));
  try {
    const root = join(dir, 'catalog');
    cpSync(ROOT, root, { recursive: true });
    const key = c.privateKeyFromSeed(Buffer.alloc(32, 3));
    const m = JSON.parse(readFileSync(join(root, 'manifest.json'), 'utf8'));
    const sig = { schema: 'agit8or-catalog/signature/1', alg: 'EdDSA', kid: c.thumbprint(key), manifest_sha256: c.manifestDigest(m),
      signature: c.b64url(edSign(null, Buffer.from(c.canonicalJson(m)), key)) };
    writeFileSync(join(root, 'manifest.sig.json'), JSON.stringify(sig));
    const pub = c.publicKeyFromJwk(c.publicJwk(key));
    assert.equal(code(() => c.verifyCatalogRelease(root, { trustedKeys: [pub] })), 'valid');
    assert.equal(code(() => c.verifyCatalogRelease(root, { trustedKeys: [c.publicKeyFromJwk(c.publicJwk(c.generatePrivateKey()))] })), 'catalog_bad_signature');
    assert.equal(code(() => c.verifyCatalogRelease(root, { trustedKeys: [pub], minVersion: '99.0.0' })), 'catalog_rollback');
    const old = c.loadCatalog(root);
    const appPath = join(root, 'applications', 'rem0te.json');
    const app = JSON.parse(readFileSync(appPath, 'utf8'));
    app.connect.status = 'preview';
    writeFileSync(appPath, JSON.stringify(app));
    assert.equal(code(() => c.verifyCatalogRelease(root, { trustedKeys: [pub] })), 'catalog_files_mismatch');
    assert.ok(c.capabilityExpansions(old, c.loadCatalog(root)).some((e) => e.includes('rem0te: connect.status planned -> preview')));
    app.connect.status = 'planned';
    app.connect.scopes = [{ scope: 'events:publish', risk: 'write', status: 'preview' }];
    writeFileSync(appPath, JSON.stringify(app));
    assert.equal(code(() => c.loadCatalog(root)), 'catalog_invalid');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
