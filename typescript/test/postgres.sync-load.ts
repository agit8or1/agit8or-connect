/** Independent processes, one shared disposable PostgreSQL schema. No production DSNs. */
import assert from 'node:assert/strict';
import { fork } from 'node:child_process';
import { createRequire } from 'node:module';
import { randomUUID } from 'node:crypto';
import { appendFileSync, readFileSync } from 'node:fs';
import { createHistogram } from 'node:perf_hooks';
import { PostgresDatabase, applySync, sha256Hex } from '../src/index.ts';

const connectionString = process.env.AGIT8OR_CONNECT_TEST_POSTGRES_DSN;
assert.ok(connectionString,'requires disposable PostgreSQL');
const { Pool } = createRequire(import.meta.url)('pg');
const seconds = Number(process.env.AGIT8OR_CONNECT_LOAD_SECONDS ?? 60);
assert.ok(Number.isInteger(seconds) && seconds >= 1 && seconds <= 600);
const workers = 4;
const schema = process.argv[2] || 'sync_' + randomUUID().replaceAll('-','');
assert.match(schema,/^sync_[a-f0-9]{32}$/);
const pool = new Pool({connectionString,max:1,connectionTimeoutMillis:10000,
  options:'-c search_path='+schema,statement_timeout:15000});
const db = new PostgresDatabase(pool);

async function work(until:number) {
  const h = createHistogram();
  let attempts = 0, applied = 0;
  while (Date.now() < until) {
    const start = process.hrtime.bigint();
    const revision = ++attempts;
    // Every worker delivers the same monotonically ordered stream.
    const change = {profile:'sample',type:'sample',data:{},revision,subject_key:'a'.repeat(64),
      event_key:sha256Hex('event'+revision),payload_hash:sha256Hex('data'+revision)};
    const result = await db.tx('sync_failed', async client => applySync(
      async (sql,args) => (await client.query(sql,args)).rows,'postgres',change,async () => {
        await client.query('INSERT INTO effects VALUES ($1)',[revision]);
      }));
    assert.ok(result === 'applied' || result === 'duplicate');
    if (result === 'applied') applied++;
    h.record(process.hrtime.bigint()-start);
  }
  assert.ok(attempts > 0);
  return {attempts,applied,p95:h.percentile(95)/1e6,p99:h.percentile(99)/1e6};
}

type Result = Awaited<ReturnType<typeof work>>;
async function run() {
  const admin = new Pool({connectionString,max:1});
  let created = false;
  try {
    await admin.query('CREATE SCHEMA '+schema);
    created = true;
    await pool.query(readFileSync(new URL('../../integration/sync.sql',import.meta.url),'utf8'));
    await pool.query('CREATE TABLE effects (revision BIGINT PRIMARY KEY)');
    const start = Date.now()+2000;
    const results = await Promise.allSettled(Array.from({length:workers},() => new Promise<Result>((resolve,reject) => {
      const proc = fork(new URL(import.meta.url),[schema,String(start)],{timeout:(seconds+35)*1000});
      let output:Result|undefined;
      proc.once('message',(m:Result) => { output = m; });
      proc.once('error',reject);
      proc.once('exit',code => code === 0 && output ? resolve(output) : reject(new Error('load worker failed')));
    })));
    const rows = results.map(r => { if (r.status === 'rejected') throw r.reason; return r.value; });
    const unique = Math.max(...rows.map(r => r.attempts));
    const total = rows.reduce((s,r) => s+r.attempts,0);
    assert.equal(rows.reduce((s,r) => s+r.applied,0),unique);
    const [verified] = (await pool.query(`SELECT
      (SELECT count(*) FROM effects) AS writes,
      (SELECT revision FROM connect_sync_cursor) AS revision,
      (SELECT count(*) FROM connect_sync_receipt WHERE outcome='applied') AS receipts`)).rows;
    for (const value of Object.values(verified)) assert.equal(Number(value),unique);
    const summary = `Postgres sync | ${workers} processes | ${seconds}s | ${total} deliveries | ${unique} writes | `+
      `${total-unique} duplicates | ${(total/seconds).toFixed(1)} deliveries/s | worst worker p95 `+
      `${Math.max(...rows.map(r=>r.p95)).toFixed(2)} ms, p99 ${Math.max(...rows.map(r=>r.p99)).toFixed(2)} ms`;
    console.log(summary);
    if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY,summary+'\n');
  } finally {
    try { if (created) await admin.query('DROP SCHEMA IF EXISTS '+schema+' CASCADE'); }
    finally { await admin.end(); }
  }
}

try {
  if (process.send) {
    const start = Number(process.argv[3]);
    assert.ok(Number.isSafeInteger(start) && Math.abs(Date.now()-start)<30000);
    await new Promise(resolve=>setTimeout(resolve,Math.max(0,start-Date.now())));
    process.send(await work(start+seconds*1000));
  } else await run();
} finally { await pool.end(); }
