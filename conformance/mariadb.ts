import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { applySync } from '../typescript/src/index.ts';

assert.equal(process.env.CONNECT_DISPOSABLE_MARIADB,'1');
const db = createRequire(import.meta.url)('mysql').createConnection({
  host:'127.0.0.1',port:3307,user:'connect',password:'connect-ci-only',database:'connect_test'
});
const query = (sql:string,args:unknown[] = []) => new Promise<Record<string,any>[]>((resolve,reject) => {
  db.query(sql,args,(error:Error|null,rows:Record<string,any>[]) =>
    error ? reject(error) : resolve(Array.isArray(rows) ? rows : []));
});
try {
  for (const [id,hash,revision,expected] of [
    ['d','e',2,'duplicate'], ['1','e',2,'unchanged'], ['2','3',2,'conflict'], ['4','5',3,'applied']
  ] as const) {
    await query('START TRANSACTION');
    const result = await applySync(query,'mysql',{profile:'test',type:'test',data:{},revision,
      event_key:id.repeat(64),subject_key:'b'.repeat(64),payload_hash:hash.repeat(64)},async change => {
        await query('INSERT INTO domain_writes VALUES (?)',[change.revision]);
      });
    assert.equal(result,expected);
    await query('COMMIT');
  }
} finally {
  db.end();
}
