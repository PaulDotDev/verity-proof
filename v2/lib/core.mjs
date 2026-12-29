import {createHash,createPrivateKey,createPublicKey,generateKeyPairSync,randomBytes,sign,verify as verifySignature} from 'node:crypto';
import {readFileSync,statSync} from 'node:fs';
import {buildPoseidon} from 'circomlibjs';
import {plonk} from 'snarkjs';
import {fileURLToPath} from 'node:url';
export const MAX_ROWS=32, MAX_VALUE=4294967295n, MAX_THRESH=137438953471n;
export const FIELD=52435875175126190479447740508185965837690552500527637822603658699938581184513n;
export const SCHEMA='verity-batch32-sum-v2';
export const RELEASE_VKEY_SHA256='dea28b7c42797ea429f4c64061073c245775aa6989c8efd83163b5a903bbfa7c';
const ROOT=new URL('../artifacts/',import.meta.url);
const PROOF_POINTS=['A','B','C','Z','T1','T2','T3','Wxi','Wxiw'];
const PROOF_EVALS=['eval_a','eval_b','eval_c','eval_s1','eval_s2','eval_zw'];
const BASE=4002409555221667393417789825735904156556882819939007885332058136124031650490837864442687629129015664037894272559787n;
const path=(file)=>fileURLToPath(new URL(file,ROOT));
const enc=(obj)=>Buffer.from(JSON.stringify(Object.fromEntries(Object.entries(obj).sort(([a],[b])=>a<b?-1:a>b?1:0))),'utf8');
const hash=(b)=>createHash('sha256').update(b).digest('hex');
const msg=(manifest)=>Buffer.concat([Buffer.from('verity/signed-batch/v2\0'),enc(manifest)]);
const shaField=(data)=>BigInt('0x'+hash(data))%FIELD;
const dec=(x,max)=>{if(typeof x!=='string'||! /^[0-9]{1,78}$/.test(x)||(x.length>1&&x[0]==='0'))throw Error('Malformed unsigned decimal');let v=BigInt(x);if(v>max)throw Error('Number out of bounds');return v;};
const exact=(o,keys)=>{if(!o||Array.isArray(o)||typeof o!=='object'||Object.keys(o).sort().join('|')!==keys.slice().sort().join('|'))throw Error('Unexpected object fields');};
const str=(s,max=128)=>{if(typeof s!=='string'||s.length<1||s.length>max||/[\u0000-\u001f\u007f]/u.test(s))throw Error('Malformed text');return s;};
const date=(s)=>{if(typeof s!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(s)||new Date(s+'T00:00:00.000Z').toISOString().slice(0,10)!==s)throw Error('Invalid date');return s;};
const time=(s)=>{if(typeof s!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(s)||new Date(s).toISOString()!==s)throw Error('Invalid timestamp');return Date.parse(s);};
const claimKeys=['issuer','metric','unit','start','end','batch','source_ref','rows','threshold'];
const manifestKeys=['schema','key_id','issued_at','expires_at','root',...claimKeys];
function checkClaim(c){exact(c,claimKeys);for(const k of ['issuer','metric','unit','batch'])str(c[k]);str(c.source_ref,512);date(c.start);date(c.end);if(c.start>c.end)throw Error('Invalid period');if(!Number.isInteger(c.rows)||c.rows<1||c.rows>MAX_ROWS)throw Error('Invalid row count');dec(c.threshold,MAX_THRESH);}
function checkManifest(m){exact(m,manifestKeys);if(m.schema!==SCHEMA)throw Error('Unknown circuit');str(m.key_id);checkClaim(Object.fromEntries(claimKeys.map(k=>[k,m[k]])));let issued=time(m.issued_at),expiry=time(m.expires_at);if(expiry<=issued||expiry-issued>30*86400000)throw Error('Invalid validity window');dec(m.root,FIELD-1n);}
const claimOf=m=>Object.fromEntries(claimKeys.map(k=>[k,m[k]]));
const withoutRoot=m=>Object.fromEntries(Object.entries(m).filter(([k])=>k!=='root'));
const scopeFor=m=>shaField(Buffer.concat([Buffer.from('verity/scope/v2\0'),enc(withoutRoot(m))])).toString();
const publicSignals=(m,meets)=>[m.root,scopeFor(m),String(m.rows),m.threshold,String(meets)];
let poseidon;
async function commit(m,values,salt){
  poseidon??=await buildPoseidon("bls12381");
  const h=xs=>poseidon.F.toObject(poseidon(xs.map(BigInt)));
  let padded=[...values,...Array(MAX_ROWS-values.length).fill(0n)];
  let acc=h([salt,scopeFor(m),BigInt(values.length)]);
  for(let i=0;i<MAX_ROWS;i+=8)acc=h([acc,...padded.slice(i,i+8)]);
  return {root:acc.toString(),padded:padded.map(String)};
}
export function parseCsv(text){
  if(typeof text!=='string'||Buffer.byteLength(text)>32768)throw Error('CSV exceeds 32 KiB');
  const lines=text.replace(/^\uFEFF/,'').replace(/\r\n/g,'\n').trimEnd().split('\n');
  if(lines.shift()!=='record_id,value'||lines.length<1||lines.length>MAX_ROWS)throw Error('Expected record_id,value and 1–32 data rows');
  const ids=new Set(),values=[];
  for(const line of lines){const [id,v,...extra]=line.split(',');if(extra.length||!id||! /^[A-Za-z0-9_.:-]{1,128}$/.test(id)||ids.has(id))throw Error('Invalid or duplicate record ID');ids.add(id);values.push(dec(v,MAX_VALUE));}
  return values;
}
export function generateIssuer(){const {privateKey,publicKey}=generateKeyPairSync('ed25519');return {privatePem:privateKey.export({format:'pem',type:'pkcs8'}),publicPem:publicKey.export({format:'pem',type:'spki'})};}
function assertPriv(key){let k=createPrivateKey(key);if(k.asymmetricKeyType!=='ed25519')throw Error('Expected Ed25519 private key');return k;}
export function loadTrust(obj){
  exact(obj,['schema','keys']);if(obj.schema!=='verity-trust-v2'||!Array.isArray(obj.keys)||obj.keys.length<1||obj.keys.length>100)throw Error('Invalid trust registry');
  const map=new Map;
  for(const e of obj.keys){exact(e,['issuer','key_id','public_key_pem','not_before','not_after','revoked','allowed']);str(e.issuer);str(e.key_id);if(typeof e.public_key_pem!=='string'||e.public_key_pem.length>250||!/^-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=\n]+-----END PUBLIC KEY-----\n?$/.test(e.public_key_pem))throw Error('Invalid public key PEM');if(time(e.not_after)<=time(e.not_before)||typeof e.revoked!=='boolean'||!Array.isArray(e.allowed)||e.allowed.length<1||e.allowed.length>64)throw Error('Invalid trust policy');const k=createPublicKey(e.public_key_pem);if(k.asymmetricKeyType!=='ed25519')throw Error('Wrong key type');for(const a of e.allowed){exact(a,['metric','unit']);str(a.metric);str(a.unit);}const id=JSON.stringify([e.issuer,e.key_id]);if(map.has(id))throw Error('Duplicate trust key');map.set(id,{...e,key:k});}
  return map;
}
export function loadVKey(file=path('verification_key.json'),expectedHash){
  const bytes=readFileSync(file);if(bytes.length>16384)throw Error('Verification key too large');const digest=hash(bytes);
  if(expectedHash!==RELEASE_VKEY_SHA256||digest!==RELEASE_VKEY_SHA256)throw Error('Verification key hash mismatch against release pin');
  const key=JSON.parse(bytes);if(key.protocol!=='plonk'||key.curve!=='bls12381'||key.nPublic!==5)throw Error('Wrong verification key');return key;
}
export async function issueProof({claim,values,privatePem,keyId,ttlHours=24,now=new Date()}){
  checkClaim(claim);if(!Array.isArray(values)||values.length!==claim.rows||values.some(v=>typeof v!=='bigint'||v<0n||v>MAX_VALUE))throw Error('Values disagree with declared data batch');
  if(!Number.isInteger(ttlHours)||ttlHours<1||ttlHours>720)throw Error('Invalid TTL');
  const manifest={schema:SCHEMA,key_id:keyId,issued_at:now.toISOString(),expires_at:new Date(now.getTime()+ttlHours*3600000).toISOString(),...claim,root:'0'};
  checkManifest(manifest);
  const salt=BigInt('0x'+randomBytes(16).toString('hex'));
  const {root,padded}=await commit(manifest,values,salt);
  manifest.root=root;
  const meets=values.reduce((a,v)=>a+v,0n)>=dec(claim.threshold,MAX_THRESH)?1:0;
  const signature=sign(null,msg(manifest),assertPriv(privatePem)).toString('base64url');
  const input={root,scope:scopeFor(manifest),n:String(claim.rows),threshold:claim.threshold,meets:String(meets),salt:salt.toString(),values:padded};
  const {proof,publicSignals:ps}=await plonk.fullProve(input,path('batch_js/batch.wasm'),path('batch.zkey'),undefined,undefined,{singleThread:true});
  if(JSON.stringify(ps)!==JSON.stringify(publicSignals(manifest,meets)))throw Error('Circuit public input order mismatch');
  return {manifest,signature,meets,proof};
}
export const verdict=(code,reason)=>({verdict:code,reason,meaning:'Relative to the authenticated issuer commitment, not independent ground truth.'});
export async function verifyPacket({claim,packet},trust,key,{now=new Date()}={}){
  try{
    checkClaim(claim);
    if(packet===null) return verdict('INSUFFICIENT_EVIDENCE','No evidence packet.');
    exact(packet,['manifest','signature','meets','proof']);
    const m=packet.manifest;checkManifest(m);
    const trusted=trust.get(JSON.stringify([m.issuer,m.key_id]));
    if(!trusted||trusted.revoked)return verdict('UNTRUSTED_SOURCE','Issuer key unknown or revoked.');
    const t=now.getTime(),issued=time(m.issued_at),expiry=time(m.expires_at),before=time(trusted.not_before),after=time(trusted.not_after);
    if(t<before||t>=after||issued<before||issued>=after)return verdict('UNTRUSTED_SOURCE','Issuer key outside trust window.');
    if(issued>t+300000||t>=expiry)return verdict('STALE_EVIDENCE','Evidence expired or issued in future.');
    if(!trusted.allowed.some(a=>a.metric===m.metric&&a.unit===m.unit))return verdict('UNTRUSTED_SOURCE','Issuer is not authorized for this metric/unit.');
    if(typeof packet.signature!=='string'||! /^[A-Za-z0-9_-]{86}$/.test(packet.signature)||!verifySignature(null,msg(m),trusted.key,Buffer.from(packet.signature,'base64url')))return verdict('INVALID_EVIDENCE','Signature failed.');
    if(enc(claim).compare(enc(claimOf(m)))!==0)return verdict('CONTEXT_MISMATCH','Requested source, metric, period, batch, row count or threshold differs from signed claim.');
    if(packet.proof===null)return verdict('INSUFFICIENT_EVIDENCE','Missing proof.');
    if(packet.meets!==0&&packet.meets!==1)return verdict('INVALID_EVIDENCE','Result bit is invalid.');
    exact(packet.proof,[...PROOF_POINTS,...PROOF_EVALS,'protocol','curve']);
    if(JSON.stringify(packet.proof).length>12000||packet.proof.protocol!=='plonk'||packet.proof.curve!=='bls12381')return verdict('INVALID_EVIDENCE','Proof shape or protocol invalid.');
    for(const k of PROOF_EVALS)dec(packet.proof[k],FIELD-1n);
    for(const k of PROOF_POINTS){const pt=packet.proof[k];if(!Array.isArray(pt)||pt.length!==3||pt[2]!=='1'||pt.slice(0,2).some(x=>typeof x!=='string'||! /^\d{1,115}$/.test(x)||(x.length>1&&x[0]==='0')||BigInt(x)>=BASE))return verdict('INVALID_EVIDENCE','Malformed proof point.');}
    const good=await plonk.verify(key,publicSignals(m,packet.meets),packet.proof);
    if(!good)return verdict('INVALID_EVIDENCE','Proof failed.');
    return packet.meets?verdict('VERIFIED','Proof establishes that the committed sum is at least the signed threshold.'):verdict('CONTRADICTED','Proof establishes that the committed sum is below the signed threshold.');
  }catch{return verdict('INVALID_EVIDENCE','Malformed or non-verifiable evidence.');}
}
export function sourceClaim(m){return claimOf(m)}
export function readJsonBounded(file,max=65536){if(statSync(file).size>max)throw Error('File too large');return JSON.parse(readFileSync(file,'utf8'))}
export function sha256File(file){return hash(readFileSync(file))}
