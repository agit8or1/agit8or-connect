import test from 'node:test';
import assert from 'node:assert/strict';
import { authorizeTenant, checkSourceBinding, checkSourceRollback, Circuit, classifyFailure, discover,
  discoveryUrl, Health, parseDiscoveryDocument, previewSourceChange, ReconnectPolicy, SourcePolicy,
  SqliteDatabase, SqliteEventQueue, SqliteSourcePolicyStore, transition, type SourceRule } from '../src/index.ts';

const base = 'https://example.test/sub';
const url = discoveryUrl(base);
const endpoints = { pairing: base, pairing_status: base+'/{request_id}', events: base, jwks: base, token: base };
const doc = { protocol: 'agit8or-connect', versions: [2,1], app: { type: 'test', installation_id: 'i' },
  endpoints, capabilities: [{ scope: 'x:read', risk: 'read' }, { scope: 'x:future', risk: 'future' }] };

test('discovery negotiates v1 and keeps same-origin templates, ignores unknown capabilities', async () => {
  assert.equal(discoveryUrl(url+'/'), url);
  const info = parseDiscoveryDocument(doc,url);
  assert.equal(info.version,'1');
  assert.equal(info.endpoints.pairing_status, endpoints.pairing_status);
  assert.deepEqual(info.catalog.defaultSet(),['x:read']);
  assert.equal(info.catalog.scopes.length,1);
  for (const token of ['', 'https://other.test',base.replace('https','http'),'https://example.test:8443',
    'https://user@example.test','relative']) {
    assert.throws(() => parseDiscoveryDocument({...doc,endpoints:{...endpoints,token}},url),{code:'invalid_request'});
  }
  assert.throws(() => parseDiscoveryDocument({...doc,versions:[2]},url),{code:'unsupported_version'});
  const transport = (body: Buffer) => ({ async request(method: string, target: string) {
    assert.equal(method,'GET');
    assert.equal(target,url);
    return { status:200, body, headers:{}, peerAddress:'', warnings:[], header:()=> '',
      certificate:{ subject:'',issuer:'',sans:[],not_after:0,spki_sha256:'',serial:'' } };
  } });
  assert.equal((await discover(transport(Buffer.from(JSON.stringify(doc))),base)).installationId,'i');
  for (const body of [Buffer.from('{'), Buffer.alloc(262145)]) {
    await assert.rejects(discover(transport(body),base),{status:502});
  }
});

test('tenant resolution requires both scopes and exact authenticated connection and remote id', () => {
  const scope = 'x:read';
  const grant = { active:true, connectionId:'c', remoteTenantId:'r', localTenant:123, scopes:[scope] };
  const resolver = { resolve: () => grant };
  assert.equal(authorizeTenant(resolver,'c','r',scope,[scope]).localTenant,123);
  for (const [cid,id] of [['b','r'],['c','other'],['c','bad id']])
    assert.throws(() => authorizeTenant(resolver,cid,id,scope,[scope]),{code:'tenant_not_granted'});
  assert.throws(() => authorizeTenant(resolver,'c','r',scope,[]),{code:'insufficient_scope'});
  assert.throws(() => authorizeTenant(resolver,'c','r','x:write',['x:write']),{code:'insufficient_scope'});
  grant.active = false;
  assert.throws(() => authorizeTenant(resolver,'c','r',scope,[scope]),{status:403});
});

test('activation requires testing, pass, and released kill switch', () => {
  assert.equal(transition('testing','active',{testPassed:true}),'active');
  assert.throws(() => transition('testing','active'),{code:'invalid_transition'});
  assert.throws(() => transition('revoked','testing'),{code:'invalid_transition'});
  assert.throws(() => transition('suspended','testing',{killSwitch:true}),{code:'kill_switch'});
});

test('probe isolation, recovery and sticky security block', () => {
  const p = new ReconnectPolicy(), c = new Circuit();
  for (let i=0;i<3;i++) p.onFailure(c,100,'transport_error');
  assert.ok(c.nextAttemptAt >= 148 && c.nextAttemptAt <= 172);
  assert.equal(p.mayCall(c,101,{probe:true}),false);
  assert.equal(p.mayCall(c,200),false);
  assert.equal(p.mayCall(c,200,{probe:true}),true);
  assert.equal(p.mayCall(c,201,{probe:true}),false);
  p.onSuccess(c);
  assert.equal(p.mayCall(c,202),true);
  assert.equal(p.mayCall(c,202,{connectionState:'suspended'}),false);
  p.onFailure(c,202,'identity_changed',503);
  p.onSuccess(c);
  assert.equal(p.mayCall(c,999,{probe:true}),false);
  assert.equal(classifyFailure('key_corrupt',503),'local');
  assert.equal(classifyFailure('',404),'permanent');
});

test('health needs two full passes to recover', () => {
  const h = new Health();
  h.record(0,{ok:true});
  assert.equal(h.record(301,{ok:false,transport:true}),'offline');
  assert.equal(h.record(302,{ok:true,fullPass:false}),'degraded');
  assert.equal(h.record(303,{ok:true}),'degraded');
  assert.equal(h.record(304,{ok:true}),'connected');
  assert.equal(h.history.length,3);
});

const ip = '203.0.113.9';
const inst: SourceRule = {net:'203.0.113.0/24',layer:'installation'};
const conn = {net:ip+'/32',connection_id:'a'};
const opts = {route:'token',connectionId:'a',now:5};
test('both source layers, binding, active discovery and temporary pairing', () => {
  const p = new SourcePolicy(1,[inst,conn,{net:conn.net,purpose:'pairing',temporary:true,expires_at:5}]);
  const d = p.evaluate('::ffff:'+ip,opts);
  checkSourceBinding(d,'a');
  assert.throws(() => checkSourceBinding(d,'b'),{status:403});
  assert.equal(p.evaluate(ip,{route:'discovery',activeConnections:['a'],now:5}).allowed,true);
  assert.equal(p.evaluate(ip,{route:'discovery',now:5}).allowed,false);
  assert.equal(p.evaluate(ip,{route:'pairing',now:4}).allowed,true);
  assert.equal(p.evaluate(ip,{route:'pairing',now:5}).allowed,false);
  assert.equal(new SourcePolicy(2,[conn]).evaluate(ip,opts).allowed,false);
  assert.equal(new SourcePolicy(2,[inst]).evaluate(ip,opts).allowed,false);
  for (const net of ['10.0.0.0/8','10.0.0.0/24','203.0.113.9/24','bad','::/0'])
    assert.throws(() => new SourcePolicy(1,[{...conn,net}]),{code:'invalid_source_rule'});
});

test('preview reports lockout and rollback cannot drop deny or extend allow', () => {
  const a = new SourcePolicy(1,[inst,conn]);
  const b = new SourcePolicy(2,[inst,conn,{...conn,action:'deny'}]);
  assert.deepEqual(previewSourceChange(a,b,{a:[ip]}).lockedOut,[['a',ip]]);
  checkSourceRollback(a,b);
  assert.throws(() => checkSourceRollback(b,a),{code:'invalid_request'});
  assert.throws(() => checkSourceRollback(new SourcePolicy(3,[inst,{...conn,expires_at:10}]),a));
});

test('policy versions and persisted digest', t => {
  const db = new SqliteDatabase(':memory:');
  t.after(() => db.close());
  db.migrate();
  const store = new SqliteSourcePolicyStore(db);
  const p = new SourcePolicy(1,[inst,conn]);
  store.put(p,null);
  assert.equal(store.get().digest(),p.digest());
  assert.throws(() => store.put(p,1),{code:'conflict'});
  db.db.exec('UPDATE connect_source_policy SET version=2');
  assert.throws(() => store.get(),{code:'source_policy_unavailable'});
});

test('outbox leases, retries, dead letters, aging and revocation', t => {
  const db = new SqliteDatabase(':memory:');
  t.after(() => db.close());
  db.migrate();
  let now = 100;
  const q = new SqliteEventQueue(db,{clock:()=>now,lease:5,maxAge:60,maxReached:2});
  const event = {event_id:'e',connection_id:'c',event_type:'x',tenant:'t',body:Buffer.from('{}')};
  assert.equal(q.enqueue(event),1);
  assert.throws(() => q.enqueue(event));
  assert.equal(q.enqueue({...event,event_id:'f'}),2);
  assert.equal(q.claim('c','a').length,2);
  assert.deepEqual(q.claim('c','b'),[]);
  now += 5;
  assert.equal(q.markDelivered('e','a'),false);
  assert.equal(q.claim('c','b').length,2);
  assert.equal(q.recordFailure('e','a',{reached:true}),'not_leased');
  assert.equal(q.recordFailure('e','b',{reached:false,retryAt:106}),'pending');
  assert.equal(q.recordFailure('f','b',{reached:true,httpStatus:403}),'dead');
  assert.deepEqual(q.claim('c','c'),[]);
  now++;
  assert.equal(q.claim('c','c')[0].attempts,0);
  assert.equal(q.recordFailure('e','c',{reached:true,retryAt:now}),'pending');
  q.claim('c','d');
  assert.equal(q.recordFailure('e','d',{reached:true}),'dead');
  assert.equal(q.requeue('e'),true);
  assert.equal(q.claim('c','z')[0].event_id,'e');
  assert.equal(q.markDelivered('e','z'),true);
  q.requeue('f');
  now += 61;
  assert.deepEqual(q.claim('c','z'),[]);
  assert.deepEqual(q.counts('c'),{dead:1,delivered:1});
  q.requeue('f');
  q.claim('c','w');
  assert.equal(q.cancelConnection('c'),1);
  assert.equal(q.markDelivered('f','w'),false);
});
