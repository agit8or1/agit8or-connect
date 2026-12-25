// msp-* helpers on the shared vectors (test-vectors/msp-contracts.json), identical results to Python and PHP.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import * as c from '../src/index.ts';

const HERE = dirname(fileURLToPath(import.meta.url));
const DIR = process.env.AGIT8OR_CONNECT_VECTORS ?? join(HERE, '..', '..', 'test-vectors');
const v = JSON.parse(readFileSync(join(DIR, 'msp-contracts.json'), 'utf8'));
const cat = c.loadCatalog(join(HERE, '..', '..', 'catalog'));
const run = async (fn: () => unknown) => {
  try { return [null, await fn()]; } catch (e) {
    if (e instanceof c.ConnectError) return [e.code, null];
    throw e;
  }
};
const lookup = (links: Record<string, unknown>) => async (key: string) =>
  (Object.prototype.hasOwnProperty.call(links, key) ? links[key] : null) as Record<string, unknown> | null;

test('msp constants', () => {
  assert.ok(v.notice.includes('TEST-ONLY'));
  assert.deepEqual(v.resources, Object.fromEntries(Object.entries(c.MSP_RESOURCES).map(([k, r]) => [k, [...r]])));
  assert.deepEqual(v.sensitive_fields, c.MSP_SENSITIVE_FIELDS);
});

test('msp selectFields vectors', async () => {
  for (const [i, k] of v.select.entries())
    assert.deepEqual(await run(() => c.selectFields(cat, k.schema, k.data, k.approved)), [k.error, k.expect], String(i));
});

test('msp export vectors', async () => {
  for (const [i, k] of v.export.entries())
    assert.deepEqual(await run(() => c.exportMspRecords(cat, k.kind, k.negotiated, k.scopes, k.approved, k.selection, k.rows)),
      [k.error, k.expect], String(i));
});

test('msp preview vectors', async () => {
  for (const k of v.preview)
    assert.deepEqual(await run(() => c.previewMspRecords(cat, k.kind, k.binding, k.response, lookup(k.links))),
      [k.error, k.expect], k.name);
});

test('msp apply vectors', async () => {
  for (const k of v.apply) {
    const writes: unknown[] = [];
    const got = await run(() => c.applyMspRecord(cat, k.kind, k.binding, k.response, lookup(k.links), k.decision,
      async (action, row, target, fields) => { writes.push([action, row.id, target, fields]); }));
    assert.deepEqual(got, [k.error, k.expect], k.name);
    assert.deepEqual(writes, k.writes, k.name);
  }
});
