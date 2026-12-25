import test from 'node:test';
import assert from 'node:assert/strict';
import { AsyncActionApprovals, AsyncRateLimiter, GuardedTransport, MemoryActionApprovalStore,
  MemoryRateLimitStore, RateLimiter, newDestination, type AsyncActionApprovalStore } from '../src/index.ts';

const input = { connectionId:'c', tenant:'t', target:'target', actionType:'demo', params:{ mode:1 },
  operator:'alice', requiredScope:'test:write' };
const admin = { adminId:'bob', reauthenticatedAt:100 };
function fixture() {
  const memory = new MemoryActionApprovalStore();
  const store: AsyncActionApprovalStore = {
    async create(r) { memory.create(r); },
    async get(id) { return memory.get(id); },
    async decide(...args) { return memory.decide(...args); },
    async consume(...args) { return memory.consume(...args); }
  };
  const state = { now:100, stopped:false };
  const policy = new AsyncActionApprovals(store,{ clock:()=>state.now, killSwitch:()=>state.stopped, ttl:600 });
  return { memory,store,state,policy };
}

test('async approvals require recent independent authorization and exact single-use binding', async () => {
  const { policy } = fixture();
  const { id } = await policy.request(input);
  await assert.rejects(policy.decide(id,true,{ ...admin,adminId:'alice' }),{ code:'second_admin_required' });
  for (const reauthenticatedAt of [NaN,Infinity,161,-201])
    await assert.rejects(policy.decide(id,true,{ ...admin,reauthenticatedAt }),{ code:'reauthentication_required' });
  await policy.decide(id,true,admin);
  for (const mismatch of [{ tenant:'other' },{ connectionId:'other' },{ params:{ mode:2 } }])
    await assert.rejects(policy.consume(id,{ ...input,...mismatch }),{ code:'action_approval_required' });
  await policy.consume(id,input);
  await assert.rejects(policy.consume(id,input),{ code:'action_approval_required' });
});

test('admin freshness and emergency stop are rechecked after asynchronous lookup', async () => {
  const { memory,store,state,policy } = fixture();
  const { id } = await policy.request(input);
  store.get = async key => { state.now += 301; return memory.get(key); };
  await assert.rejects(policy.decide(id,true,admin),{ code:'reauthentication_required' });
  state.now = 100;
  store.get = async key => { state.stopped = true; return memory.get(key); };
  await assert.rejects(policy.decide(id,true,admin),{ code:'kill_switch' });
  assert.equal(memory.get(id)?.status,'pending');
  await policy.decide(id,false,admin);
  assert.equal(memory.get(id)?.status,'denied');
});

test('stop during consumption prevents execution even after the store commits', async () => {
  const { memory,store,state,policy } = fixture();
  const { id } = await policy.request(input);
  await policy.decide(id,true,admin);
  store.consume = async (...args) => { state.stopped = true; return memory.consume(...args); };
  await assert.rejects(policy.consume(id,input),{ code:'kill_switch' });
  assert.equal(memory.get(id)?.status,'consumed');
});

test('async and sync sliding windows agree across rollover, refusal and decay', async () => {
  let now = 119;
  const clock = () => now;
  const rules = { demo:{ limit:2,window:60 } };
  const sync = new RateLimiter(new MemoryRateLimitStore(),rules,clock);
  const memory = new MemoryRateLimitStore();
  const policy = new AsyncRateLimiter({
    async hit(...args) { return memory.hit(...args); },
    async get(...args) { return memory.get(...args); }
  },rules,clock);
  for (let i=0;i<2;i++) assert.deepEqual(await policy.hit('demo','a'),sync.hit('demo','a'));
  await assert.rejects(policy.ensureBelow('demo','a'),{ code:'rate_limited',retryAfter:1 });
  now = 120;
  await assert.rejects(policy.check('demo','a'),{ code:'rate_limited',retryAfter:60 });
  assert.throws(() => sync.check('demo','a'),{ code:'rate_limited' });
  now = 150;
  assert.deepEqual(await policy.hit('demo','a'),sync.hit('demo','a'));
  assert.equal(await policy.check('demo','b'),1);
  now = 240;
  assert.equal(await policy.ensureBelow('demo','a'),0);
});

test('invalid rate data, unknown rules and rejected reads fail closed', async () => {
  const policy = new AsyncRateLimiter({ async get() { throw new Error('offline'); }, async hit() { return 1; } });
  for (const rule of ['api.connection','constructor','missing'])
    await assert.rejects(policy.check(rule,'c'),{ code:'rate_limit_unavailable',status:503 });
  policy.store.get = async () => NaN;
  await assert.rejects(policy.check('api.connection','c'),{ code:'rate_limit_unavailable' });
});

test('each transport request awaits the latest policy within its total deadline', async () => {
  const d = newDestination('c','peer.example.test',443,['203.0.113.9/32']);
  let loads = 0, resolutions = 0;
  const transport = new GuardedTransport({ async get() {
    loads++;
    if (loads === 1) return d;
    if (loads === 2) return { ...d,state:'security_blocked' as const };
    return new Promise<never>(()=>{});
  } },'c',{ totalTimeoutMs:100, resolver:async () => { resolutions++; return []; } });
  const request = () => transport.request('GET','https://peer.example.test/api');
  await assert.rejects(request(),{code:'transport_error'});
  await assert.rejects(request(),{code:'security_blocked'});
  await assert.rejects(request(),{code:'deadline_exceeded',status:504});
  assert.equal(resolutions,1);
});
