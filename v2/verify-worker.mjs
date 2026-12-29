import {loadTrust,loadVKey,verifyPacket,readJsonBounded} from './lib/core.mjs';
let input='';
try{
 for await(const s of process.stdin){input+=s;if(Buffer.byteLength(input)>32768)throw Error('too large');}
 const res=await verifyPacket(JSON.parse(input),loadTrust(readJsonBounded(process.env.VERITY_TRUST_FILE)),loadVKey(process.env.VERITY_VKEY_FILE,process.env.VERITY_VKEY_SHA256));
 process.stdout.write(JSON.stringify(res));process.exit(0);
}catch{process.stderr.write('worker failure');process.exit(1);}
