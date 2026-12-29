import {generateIssuer,parseCsv,issueProof,loadTrust,loadVKey,verifyPacket,sha256File} from '../lib/core.mjs';
import {readFileSync,writeFileSync} from 'node:fs';
const claim=JSON.parse(readFileSync('examples/claim.json'));
const keys=generateIssuer(),values=parseCsv(readFileSync('examples/census-2020.csv','utf8'));
const now=new Date(),trustRaw={schema:'verity-trust-v2',keys:[{issuer:claim.issuer,key_id:'example-importer-1',public_key_pem:keys.publicPem,not_before:new Date(now.getTime()-86400000).toISOString(),not_after:new Date(now.getTime()+30*86400000).toISOString(),revoked:false,allowed:[{metric:claim.metric,unit:claim.unit}]}]};
const t=Date.now();const packet=await issueProof({claim,values,privatePem:keys.privatePem,keyId:'example-importer-1',ttlHours:24,now});
console.log('Proved in ms',Date.now()-t,'proof keys',Object.keys(packet.proof),'meets',packet.meets,'size',JSON.stringify(packet).length);
const key=loadVKey(undefined,sha256File('artifacts/verification_key.json'));const res=await verifyPacket({claim,packet},loadTrust(trustRaw),key);
console.log(res);
writeFileSync('examples/packet.json',JSON.stringify(packet,null,2)+'\n');
writeFileSync('examples/trust.json',JSON.stringify(trustRaw,null,2)+'\n');
process.exit(res.verdict==='VERIFIED'?0:1)
