/** Explicit opt-in only. CI supplies node-pg separately from the dependency-free SDK. */
import { readFileSync } from 'node:fs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { createRequire } from 'node:module';
import * as c from '../src/index.ts';

test('PostgreSQL contention and recovery on an isolated schema', async t => {
  const connectionString = process.env.AGIT8OR_CONNECT_TEST_POSTGRES_DSN;
  assert.ok(connectionString,'a disposable PostgreSQL DSN is required');
  const { Pool } = createRequire(import.meta.url)('pg');
  const schema = 'ac_' + randomUUID().replaceAll('-','');
  const admin = new Pool({ connectionString, max:1 });
  const pool = new Pool({ connectionString, options:'-c search_path='+schema, max:8 });
  t.after(async () => {
    await pool.end();
    try { await admin.query('DROP SCHEMA IF EXISTS '+schema+' CASCADE'); }
    finally { await admin.end(); }
  });
  await admin.query('CREATE SCHEMA '+schema);
  const db = new c.PostgresDatabase(pool);
  await db.migrate();
  await db.migrate();
  let now = 1800000000;
  const clock = () => now;
  const batch = <T>(fn: (i: number) => Promise<T>, n = 64) => Promise.all(Array.from({length:n},(_,i) => fn(i)));

  await pool.query(readFileSync(new URL('../../integration/sync.sql',import.meta.url),'utf8'));
  const change = { profile:'test',type:'test',data:{},revision:1,event_key:'a'.repeat(64),
    subject_key:'b'.repeat(64),payload_hash:'c'.repeat(64) };
  let writes = 0;
  const receive = (fail:boolean) => db.tx('sync_unavailable', client =>
    c.applySync(async (sql,args) => (await client.query(sql,args)).rows,'postgres',change,async () => {
      if (fail) throw new Error('simulate rollback');
      writes++;
    }));
  await assert.rejects(receive(true));
  const outcomes = await batch(() => receive(false));
  assert.equal(outcomes.filter(x => x === 'duplicate').length,63);
  assert.equal(outcomes.filter(x => x === 'applied').length,1);
  assert.equal(writes,1);

  const replay = new c.PostgresReplayStore(db,clock);
  assert.equal((await batch(() => replay.reserve('proof','one',now+2))).filter(Boolean).length,1);
  now += 2;
  assert.equal(await replay.reserve('proof','one',now+2),true);
  now += 3;
  assert.equal(await replay.purge(),1);
  const rates = new c.PostgresRateLimitStore(db);
  const hits = await batch(() => rates.hit('bucket',now,60));
  assert.equal(new Set(hits).size,64);
  assert.equal(await rates.get('bucket',now),64);

  const limiter = new c.AsyncRateLimiter(rates,{ demo:{ limit:10,window:60 } },clock);
  const decisions = await batch(() => limiter.hit('demo','tenant'));
  assert.equal(decisions.filter(d => d.allowed).length,10);
  assert.equal(await limiter.check('demo','other'),1);

  const log = new c.PostgresAuditLog(db,clock);
  // Wait until Python has connected, then start both writers on the same schema.
  const python = spawn('python', ['-u','-c',`
import os
from agit8or_connect.storage import PostgresBackend, SqlAuditLog
backend = PostgresBackend(os.environ['AGIT8OR_CONNECT_TEST_POSTGRES_DSN'])
log = SqlAuditLog(backend)
assert log.head() is None
print('ready')
input()
for i in range(16):
    log.append({'op':'python', 'i':i})
`], { cwd:new URL('../../python/',import.meta.url), stdio:['pipe','pipe','inherit'],
    env:{ ...process.env,PGOPTIONS:'-c search_path='+schema }, timeout:60000 });
  const finished = once(python,'close');
  const output = createInterface({ input:python.stdout });
  const ready = await Promise.race([once(output,'line'),finished]);
  assert.equal(ready[0],'ready');
  python.stdin.end('go\n');
  const [written,[exitCode]] = await Promise.all([
    batch(i => log.append({ op:'check',i,password:'private test value' })),finished
  ]);
  assert.equal(exitCode,0);
  assert.equal(new Set(written.map(r => r.seq)).size,64);
  const key = c.generatePrivateKey();
  const cp = await log.checkpoint(key,'test');
  assert.deepEqual(await log.checkpoints(),[cp]);
  const entries = await log.entries();
  assert.equal(c.auditExport(entries,cp.jws,key,'test').entries.length,80);
  assert.equal(entries.filter(e => (e.record as { op:string }).op === 'python').length,16);
  assert.equal(JSON.stringify(entries).includes('private test value'),false);

  const sources = new c.PostgresSourcePolicyStore(db);
  await sources.put(new c.SourcePolicy(1),null);
  const edits = await Promise.allSettled([2,3].map(n => sources.put(new c.SourcePolicy(n),1)));
  assert.equal(edits.filter(e => e.status === 'fulfilled').length,1);
  assert.ok((await sources.get()).version > 1);
  const dest = new c.PostgresDestinationStore(db);
  await dest.put(c.newDestination('c','peer.example.test',443,['203.0.113.9/32']),null);
  const transport = new c.GuardedTransport(dest,'c');
  assert.equal((await transport.destination()).version,1);
  assert.equal((await dest.block('c',{})).state,'security_blocked');

  await assert.rejects(transport.destination(),{code:'security_blocked'});

  const approvals = new c.PostgresActionApprovalStore(db,clock);
  const r = { id:'one',connection_id:'c',tenant:'t',target:'x',action_type:'demo',params_sha256:c.actionParamsDigest({}),
    operator:'admin1',required_scope:'x:write',requested_at:now,expires_at:now+60 };
  await approvals.create(r);
  assert.equal((await approvals.get(r.id))?.requested_at,now);
  assert.equal(await approvals.decide(r.id,true,'admin1'),false);
  assert.equal(await approvals.decide(r.id,true,'admin2'),true);
  assert.equal(await approvals.consume(r.id,{...r,tenant:'other'}),false);
  assert.equal((await batch(() => approvals.consume(r.id,r))).filter(Boolean).length,1);

  const actions = new c.AsyncActionApprovals(approvals,{clock});
  const action = {connectionId:'c',tenant:'t',target:'x',actionType:'demo',params:{mode:1},
    operator:'admin1',requiredScope:'x:write'};
  const req = await actions.request(action);
  await actions.decide(req.id,true,{adminId:'admin2',reauthenticatedAt:now});
  const attempts = await Promise.allSettled(Array.from({length:32},() => actions.consume(req.id,action)));
  assert.equal(attempts.filter(a => a.status === 'fulfilled').length,1);
  for (const a of attempts) if (a.status === 'rejected') assert.equal(a.reason.code,'action_approval_required');

  const queue = new c.PostgresEventQueue(db,{clock,lease:10,maxAge:120});
  const event = {connection_id:'c',event_type:'demo',tenant:'t',body:Buffer.from('{"ok":true}')};
  const seq = await batch(i => queue.enqueue({...event,event_id:String(i)}));
  assert.equal(new Set(seq).size,64);
  const claims = await batch(i => queue.claim('c','worker'+i,8),8);
  assert.equal(new Set(claims.flat().map(r => r.event_id)).size,64);
  assert.equal(claims.flat().length,64);
  const id = claims[0][0].event_id;
  assert.equal(await queue.recordFailure(id,'worker0',{reached:false,retryAt:now}),'pending');
  assert.equal((await queue.claim('c','retry'))[0].attempts,0);
  assert.equal(await queue.recordFailure(id,'retry',{reached:true,httpStatus:403}),'dead');
  assert.equal(await queue.requeue(id),true);
  now += 11;
  assert.equal(await queue.markDelivered(claims[1][0].event_id,'worker1'),false);
  const rows = await queue.claim('c','recovery',64);
  assert.equal(rows.length,64);
  assert.equal(await queue.markDelivered(rows[0].event_id,'recovery'),true);
  now += 121;
  assert.deepEqual(await queue.claim('c','expire',1),[]);
  assert.equal(await queue.cancelConnection('c'),62);
  assert.deepEqual(await queue.counts('c'),{cancelled:62,dead:1,delivered:1});
});
