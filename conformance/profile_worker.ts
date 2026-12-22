// Test-only worker. Ephemeral keys supplied by the harness are never used for application traffic.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { DatabaseSync } from "node:sqlite";
import { previewCustomers, applyCustomer, prepareSync, syncRoutes, applySync, generatePrivateKey, keyring, loadCatalog, publicJwk, signEvent, verifyEvent } from '../typescript/src/index.ts';
const catalog = loadCatalog(fileURLToPath(new URL('../catalog/',import.meta.url)));
const input = JSON.parse(readFileSync(0,'utf8'));
const key = generatePrivateKey();
const events = input.events.map((e: { profile:string; body:string; sender:string; receiver:string;
  connectionId:string; headers:Record<string,string> }) => {
  const body = Buffer.from(e.body,'utf8');
  const { eventId } = verifyEvent(e.headers,body,keyring([input.jwk]),e);
  const env = JSON.parse(e.body);
  assert.equal(eventId,env.id);
  assert.equal(e.sender,env.sender);
  assert.deepEqual(catalog.validateEventData(e.profile,env.type,env.data),[]);
  assert.deepEqual(catalog.receiveEventData(e.profile,env.type,env.data),{ data:env.data,errors:[] });
  return { ...e,headers:signEvent(key,{ ...e,eventId,body }) };
});
const db = new DatabaseSync(':memory:');
db.exec(readFileSync(new URL('../integration/sync.sql',import.meta.url),'utf8'));
for (const e of events) {
  if (!e.binding) continue;
  const b = e.binding;
  assert.deepEqual(syncRoutes(catalog,b.local_app,b.peer_app,b.negotiated),e.routes);
  const change = prepareSync(catalog,b,JSON.parse(e.body));
  assert.deepEqual(change,e.expected);
  let calls = 0;
  for (const outcome of ['applied','duplicate']) {
    db.exec('BEGIN IMMEDIATE');
    assert.equal(await applySync(async (sql,args) => db.prepare(sql).all(...args as string[]),
      'sqlite',change,async () => { calls++; }),outcome);
    db.exec('COMMIT');
  }
  assert.equal(calls,1);
}
db.close();
if (input.customer) {
  const {binding,response,plan} = input.customer;
  const lookup = async () => null;
  assert.deepEqual(await previewCustomers(binding,response,lookup),plan);
  const decision = {action:'link',local_id:'company-42',review:plan[0].review};
  let calls = 0;
  const write = async (action:string,row:unknown,target:string|null) => {
    assert.equal(action,'link');
    assert.deepEqual(row,plan[0]);
    assert.equal(target,'company-42');
    calls++;
  };
  await applyCustomer(binding,response,lookup,decision,write);
  await assert.rejects(applyCustomer(binding,response,lookup,{...decision,review:'stale'},write));
  assert.equal(calls,1);
}
process.stdout.write(JSON.stringify({ jwk:publicJwk(key),events }));
