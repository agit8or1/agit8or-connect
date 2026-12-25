/** Opt-in single-host baseline. Use only with a disposable database and a role allowed to create schemas. */
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
import { appendFileSync } from 'node:fs';
import { createHistogram } from 'node:perf_hooks';
import { PostgresDatabase, PostgresRateLimitStore, PostgresReplayStore, PostgresAuditLog,
  AsyncRateLimiter, verifyChain } from '../src/index.ts';

const connectionString = process.env.AGIT8OR_CONNECT_TEST_POSTGRES_DSN;
assert.ok(connectionString,'set AGIT8OR_CONNECT_TEST_POSTGRES_DSN to a disposable database');
const seconds = Number(process.env.AGIT8OR_CONNECT_LOAD_SECONDS ?? 15);
assert.ok(Number.isInteger(seconds) && seconds >= 1 && seconds <= 600,'duration must be 1–600 seconds');
const { Pool } = createRequire(import.meta.url)('pg');
const schema = 'ac_load_' + randomUUID().replaceAll('-','');
const admin = new Pool({ connectionString,max:1 });
const pool = new Pool({ connectionString,options:'-c search_path='+schema,max:8,statement_timeout:10000 });
const db = new PostgresDatabase(pool);
const audit = new PostgresAuditLog(db);
const rates = new PostgresRateLimitStore(db);
const replays = new PostgresReplayStore(db);
const histogram = createHistogram();
const bucket = 'load';
const clients = 8;

async function worker(id: number, until: number, start: number) {
  // Reuse a fixed window so every client contends on the same row for the whole run.
  const limiter = new AsyncRateLimiter(rates,{ load:{limit:100000000,window:3600} },()=>start);
  let count = 0, writes = 0;
  while (performance.now() < until) {
    const t = process.hrtime.bigint();
    assert.ok(await replays.reserve('load',id+'-'+count,start+seconds+3600));
    await limiter.check(bucket,'shared');
    if (count % 10 === 0) {
      await audit.append({ op:'load.sample',client:id,index:count });
      writes++;
    }
    histogram.record(process.hrtime.bigint()-t);
    count++;
  }
  return {count,writes};
}

try {
  await admin.query('CREATE SCHEMA '+schema);
  await db.migrate();
  const epoch = Math.floor(Date.now()/1000);
  const begin = performance.now();
  const results = await Promise.allSettled(Array.from({ length:clients },(_,i) => worker(i,begin+seconds*1000,epoch)));
  const elapsed = (performance.now()-begin)/1000;
  let count = 0, writes = 0;
  for (const r of results) {
    if (r.status === 'rejected') throw r.reason;
    assert.ok(r.value.count > 0);
    count += r.value.count;
    writes += r.value.writes;
  }
  assert.equal(histogram.count,count);
  const totals = (await pool.query(`SELECT
    (SELECT count(*) FROM connect_replay) AS reservations,
    (SELECT sum(count) FROM connect_ratelimit) AS hits,
    (SELECT count(*) FROM connect_audit) AS entries`)).rows[0];
  assert.equal(Number(totals.reservations),count);
  assert.equal(Number(totals.hits),count);
  assert.equal(Number(totals.entries),writes);
  let cursor = 0, previous = '0'.repeat(64);
  while (cursor < writes) {
    const page = await audit.entries(cursor,1000);
    assert.ok(page.length);
    assert.equal(verifyChain(page,previous),null);
    for (const entry of page) { assert.equal(entry.seq,++cursor); previous = entry.hash; }
  }
  const ms = (p: number) => (histogram.percentile(p)/1e6).toFixed(2);
  const summary = `PostgreSQL single-host baseline | ${clients} clients | ${elapsed.toFixed(2)} s | ${count} cycles | ` +
    `${writes} audit appends | ${(count/elapsed).toFixed(1)} cycles/s | p50 ${ms(50)} ms | p95 ${ms(95)} ms | p99 ${ms(99)} ms`;
  console.log(summary);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY,summary+'\n');
} finally {
  await pool.end();
  try { await admin.query('DROP SCHEMA IF EXISTS '+schema+' CASCADE'); }
  finally { await admin.end(); }
}
