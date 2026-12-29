import {readFileSync,writeFileSync,statSync} from 'node:fs';
import {generateIssuer, parseCsv, issueProof, loadTrust,loadVKey,verifyPacket,readJsonBounded} from './lib/core.mjs';
const args=process.argv.slice(2), cmd=args.shift();
const usage='keygen PRIVATE.pem PUBLIC.pem | issue CLAIM.json DATA.csv PRIVATE.pem KEY_ID PACKET.json | verify CLAIM.json PACKET.json TRUST.json VKEY_SHA256';
try{
 if(cmd==='keygen'&&args.length===2){
  const k=generateIssuer();writeFileSync(args[0],k.privatePem,{mode:0o600,flag:'wx'});writeFileSync(args[1],k.publicPem,{mode:0o644,flag:'wx'});
  console.log('Ed25519 issuer keys written. Keep the private key offline.');
 }else if(cmd==='issue'&&args.length===5){
  const [claim,csv,pem,keyId,out]=args;
  if(statSync(csv).size>32768||statSync(pem).size>16384)throw Error('Input too large.');
  if((statSync(pem).mode&0o077)!==0&&process.platform!=='win32')throw Error('Issuer private key needs permissions 0600.');
  const packet=await issueProof({claim:readJsonBounded(claim,4096),values:parseCsv(readFileSync(csv,'utf8')),privatePem:readFileSync(pem),keyId});
  writeFileSync(out,JSON.stringify(packet,null,2)+'\n',{mode:0o600,flag:'wx'}); console.log('Proof packet created. No private row values or salt included.');
 }else if(cmd==='verify'&&args.length===4){
  const [claim,packet,trust,hash]=args;
  const res=await verifyPacket({claim:readJsonBounded(claim,4096),packet:readJsonBounded(packet,32768)},loadTrust(readJsonBounded(trust)),loadVKey(undefined,hash));
  console.log(JSON.stringify(res,null,2));if(!['VERIFIED','CONTRADICTED'].includes(res.verdict))process.exitCode=2;
 }else throw Error(usage);
}catch(e){console.error('Error:',e.message);process.exitCode=1;}

// snarkjs may retain worker threads; CLI has completed its only operation.
process.exit(process.exitCode ?? 0);
