import test from 'node:test';
import assert from 'node:assert/strict';
import { pushSt0rBackup, st0rBackupFeed, type TransportResponse } from '../src/index.ts';

const mapping = { serverId:'srv1',clientId:17,assetName:'FS01',rem0teComputerId:'computer1' };
const file = { id:1,clientid:17,backuptime:1767225600000,complete:true,image:false,path:'/private/example' };
const image = { ...file,image:true,restorable:true,size_bytes:100 };
const snapshot = { ...mapping,file:[file],image:[image] };

test('St0r rows retain separate file and image identities and exclude unusable points and paths', () => {
  const feed = st0rBackupFeed(mapping,{ ...snapshot, image:[image,{ ...image,id:2,size_bytes:0 },
    { ...image,id:3,restorable:false }], file:[file,{ ...file,id:2,complete:false }] });
  const [asset] = feed.assets;
  assert.equal(asset.recoveryPoints.length,2);
  assert.equal(new Set(asset.recoveryPoints.map(p=>p.externalId)).size,2);
  assert.equal(asset.recoveryPoints[0].pointAt,'2026-01-01T00:00:00.000Z');
  assert.doesNotMatch(JSON.stringify(feed),/path|private|integrity|verified|jobs|drills|tenant|business/);
  const rows = Array.from({length:51},(_,i)=>({...file,id:i+1,backuptime:file.backuptime+i}));
  const latest = st0rBackupFeed(mapping,{...snapshot,file:rows,image:[]}).assets[0].recoveryPoints;
  assert.equal(latest.length,50);
  assert.equal(latest[0].externalId,'urb:srv1:17:file:51');
});

test('cross-server, cross-client, duplicate and timestamp unit errors are refused', () => {
  for (const change of [{serverId:'srv2'},{clientId:18},{file:[{...file,clientid:18}]},
    {file:[file,file]},{file:[{...file,backuptime:1767225600}]}])
    assert.throws(()=>st0rBackupFeed(mapping,{...snapshot,...change}),{code:'invalid_request'});
});

test('preview first, commit only on request and never on a refused preview', async () => {
  const calls: string[] = [], bodies: string[] = [];
  let valid = true;
  const options = { origin:'https://rmm.example.test',backupConnectionId:'business1',
    token:'rbk_business1_'+'a'.repeat(64), mapping,snapshot,transport:{
      async request(method:string,url:string,headers?:Record<string,string>,body?:Buffer|string) {
        assert.equal(method,'POST');
        assert.equal(headers?.Authorization,'Bearer '+options.token);
        calls.push(url);
        bodies.push(String(body));
        const data = url.endsWith('?dryRun=1') ? {dryRun:true,valid} : {assets:1};
        return { status:200,body:Buffer.from(JSON.stringify({success:true,data:{contractVersion:1,...data}})) } as TransportResponse;
      }
    }};
  await pushSt0rBackup(options);
  const path = options.origin+'/api/v1/backups/push';
  assert.deepEqual(calls,[path+'?dryRun=1']);
  await pushSt0rBackup({...options,commit:true});
  assert.deepEqual(calls.slice(1),[path+'?dryRun=1',path]);
  assert.equal(new Set(bodies).size,1);
  valid = false;
  await assert.rejects(pushSt0rBackup({...options,commit:true}),{code:'backup_push_refused'});
  await assert.rejects(pushSt0rBackup({...options,backupConnectionId:'business2'}),{code:'invalid_request'});
  assert.equal(calls.length,4);
});
