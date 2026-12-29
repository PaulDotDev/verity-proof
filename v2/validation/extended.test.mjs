import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {sign} from 'node:crypto';
import {buildPoseidon} from 'circomlibjs';
import {wtns} from 'snarkjs';
import {generateIssuer,parseCsv,issueProof,loadTrust,loadVKey,verifyPacket,sha256File,FIELD,MAX_VALUE,MAX_THRESH} from '../lib/core.mjs';

const source=JSON.parse(readFileSync('examples/claim.json','utf8'));
const raw=readFileSync('validation/census-2020-all.csv','utf8').trimEnd().split('\n');
const rows=raw.slice(1), sum=xs=>xs.reduce((a,b)=>a+b,0n);
const batches=[rows.slice(0,32),rows.slice(32)];
const expected=[195356325n,139378830n];
const values=batches.map(batch=>parseCsv('record_id,value\n'+batch.join('\n')));
const clone=structuredClone;
const keyId='extended-test-importer';
const keys=generateIssuer(), now=new Date();
const metric='Selected Census Table 2 resident population';
const issuer=source.issuer;
const reg={schema:'verity-trust-v2',keys:[{issuer,key_id:keyId,public_key_pem:keys.publicPem,not_before:new Date(now.getTime()-86400000).toISOString(),not_after:new Date(now.getTime()+3*86400000).toISOString(),revoked:false,allowed:[{metric,unit:'persons'}]}]};
const trust=loadTrust(reg),vk=loadVKey(undefined,sha256File('artifacts/verification_key.json'));
function claim(i,threshold){return {...source,metric,batch:'2020-census-table02-part-'+(i+1),rows:values[i].length,threshold:String(threshold)};}
const args={privatePem:keys.privatePem,keyId,now};
let packetA,claimA,packetB,claimB;

test('published source: all 52 areas, unique IDs and both published totals',()=>{
 assert.equal(raw[0],'record_id,value');assert.equal(rows.length,52);
 assert.equal(new Set(rows.map(x=>x.split(',')[0])).size,52);
 assert.deepEqual(values.map(sum),expected);
 assert.equal(sum(values.flat()),334735155n);
 assert.equal(sum(values.flat().slice(0,51)),331449281n);
});

test('actual full-capacity and remainder batches: equality and one-above', {timeout:240000},async()=>{
 for(let i=0;i<2;i++){
  for(const delta of [0n,1n]){
   const c=claim(i,expected[i]+delta), start=performance.now();
   const p=await issueProof({claim:c,values:values[i],...args});
   const verdict=await verifyPacket({claim:c,packet:p},trust,vk);
   assert.equal(verdict.verdict,delta===0n?'VERIFIED':'CONTRADICTED');
   console.log(JSON.stringify({batch:i+1,rows:c.rows,threshold:c.threshold,verdict:verdict.verdict,elapsedMs:Math.round(performance.now()-start),bytes:Buffer.byteLength(JSON.stringify(p))}));
   if(delta===0n){if(i===0){packetA=p;claimA=c;}else{packetB=p;claimB=c;}}
  }
 }
});

test('adversarial evidence and trust policy', {timeout:120000},async()=>{
 assert.ok(packetA&&packetB,'positive baseline proofs must exist');
 async function expect(c,p,t,code,opts={}) {assert.equal((await verifyPacket({claim:c,packet:p},t,vk,opts)).verdict,code);}
 await expect(claimB,packetA,trust,'CONTEXT_MISMATCH');
 for(const field of ['metric','unit','batch','source_ref']){
  await expect({...claimA,[field]:claimA[field]+'-changed'},packetA,trust,'CONTEXT_MISMATCH');
 }
 // An enrolled issuer cannot reuse proof bytes for a changed signed scope.
 const changed=clone(packetA),newClaim={...claimA,batch:'new-batch'};
 changed.manifest.batch=newClaim.batch;
 const canonical=JSON.stringify(Object.fromEntries(Object.entries(changed.manifest).sort(([a],[b])=>a<b?-1:a>b?1:0)));
 changed.signature=sign(null,Buffer.concat([Buffer.from('verity/signed-batch/v2\0'),Buffer.from(canonical)]),keys.privatePem).toString('base64url');
 await expect(newClaim,changed,trust,'INVALID_EVIDENCE');
 for(const field of ['eval_a','eval_b','eval_c','eval_s1','eval_s2','eval_zw']){
  const p=clone(packetA);p.proof[field]=String((BigInt(p.proof[field])+1n)%FIELD);
  await expect(claimA,p,trust,'INVALID_EVIDENCE');
 }
 for(const value of ['', '00', '-1', '1e3', FIELD.toString(), 12, null]){
  const p=clone(packetA);p.proof.eval_a=value;
  await expect(claimA,p,trust,'INVALID_EVIDENCE');
 }
 const invalidPoint=clone(packetA);invalidPoint.proof.A=['0','0','1'];
 await expect(claimA,invalidPoint,trust,'INVALID_EVIDENCE');
 const wrongCurve=clone(packetA);wrongCurve.proof.curve='bn128';
 await expect(claimA,wrongCurve,trust,'INVALID_EVIDENCE');
 const scope=clone(reg);scope.keys[0].allowed=[{metric,unit:'dollars'}];
 await expect(claimA,packetA,loadTrust(scope),'UNTRUSTED_SOURCE');
 const revoked=clone(reg);revoked.keys[0].revoked=true;
 await expect(claimA,packetA,loadTrust(revoked),'UNTRUSTED_SOURCE');
 await expect(claimA,packetA,trust,'STALE_EVIDENCE',{now:new Date(now.getTime()+24*3600000)});
 await expect(claimA,packetA,trust,'STALE_EVIDENCE',{now:new Date(now.getTime()-600000)});
 await expect(claimA,null,trust,'INSUFFICIENT_EVIDENCE');
 await expect(claimA,packetA,new Map(),'UNTRUSTED_SOURCE');
 const duplicate=clone(reg);duplicate.keys.push(clone(duplicate.keys[0]));assert.throws(()=>loadTrust(duplicate));
});

// Check constraints directly rather than relying on the high-level issuer's
// input validation. Recompute the commitment for each input before testing.
test('direct witness validation: comparator, ranges, row count, salt and padding', {timeout:180000},async()=>{
 const poseidon=await buildPoseidon('bls12381');
 const h=xs=>poseidon.F.toObject(poseidon(xs.map(BigInt)));
 function input({n=1,threshold=1n,meets=1,salt=11n,values=[1n],scope=42n}={}){
  const padded=[...values,...Array(32-values.length).fill(0n)];
  let root=h([salt,scope,BigInt(n)]);
  for(let i=0;i<32;i+=8)root=h([root,...padded.slice(i,i+8)]);
  return {root:String(root),scope:String(scope),n:String(n),threshold:String(threshold),meets:String(meets),salt:String(salt),values:padded.map(String)};
 }
 async function satisfies(inps){
  const witness={type:'mem'};
  try{await wtns.calculate(inps,'artifacts/batch_js/batch.wasm',witness);}
  catch{return false;}
  return await wtns.check('artifacts/batch.r1cs',witness);
 }
 // Baselines prove the witness calculator/checker works before negative tests.
 assert.equal(await satisfies(input()),true);
 assert.equal(await satisfies(input({threshold:2n,meets:0})),true);
 assert.equal(await satisfies(input({values:[0n],threshold:0n})),true);
 const bad=[
  ['false equality bit',input({meets:0})],
  ['invented true result',input({threshold:2n})],
  ['nonbinary result',input({meets:2})],
  ['zero row count',input({n:0,values:[0n],threshold:0n})],
  ['33 rows',input({n:33})],
  ['nonzero padding',input({n:1,values:[1n,1n]})],
  ['32-bit overflow',input({values:[MAX_VALUE+1n]})],
  ['negative field representation',input({values:[FIELD-1n]})],
  ['37-bit threshold overflow',input({threshold:MAX_THRESH+1n,meets:0})],
  ['128-bit salt overflow',input({salt:1n<<128n})],
 ];
 const wrongRoot=input();wrongRoot.root=String((BigInt(wrongRoot.root)+1n)%FIELD);
 bad.push(['wrong commitment',wrongRoot]);
 for(const [label,inps] of bad)assert.equal(await satisfies(inps),false,label);
});
