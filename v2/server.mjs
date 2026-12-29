import express from 'express';
import {createHash,timingSafeEqual} from 'node:crypto';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {loadTrust,loadVKey,readJsonBounded} from './lib/core.mjs';
const token=process.env.VERITY_API_TOKEN;
if(typeof token!=='string'||token.length<32)throw Error('Set a strong VERITY_API_TOKEN (minimum 32 characters)');
const tokenHash=t=>createHash('sha256').update(t).digest();
const expected=tokenHash(token);
loadTrust(readJsonBounded(process.env.VERITY_TRUST_FILE));
loadVKey(process.env.VERITY_VKEY_FILE,process.env.VERITY_VKEY_SHA256);
const app=express();app.disable('x-powered-by');
app.use((req,res,next)=>{res.set({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'"});next();});
app.get('/healthz',(_req,res)=>res.json({status:'ready',circuit:'verity-batch32-sum-v2'}));
app.use('/v2',(req,res,next)=>{
 const auth=req.get('authorization')??'';
 if(!auth.startsWith('Bearer ')||auth.length>1024||!timingSafeEqual(expected,tokenHash(auth.slice(7))))return res.status(401).json({error:'unauthorized'});
 next();
});
app.use('/v2',express.json({limit:'32kb',strict:true,type:'application/json'}));
let running=0,windowStart=Date.now(),requests=0;
const maxConcurrent=2;
app.post('/v2/verify',async(req,res)=>{
 if(Date.now()-windowStart>=60000){windowStart=Date.now();requests=0;}
 if(++requests>60||running>=maxConcurrent)return res.status(429).set('Retry-After','5').json({error:'busy'});
 if(!req.is('application/json'))return res.status(415).json({error:'json required'});
 if(!req.body||Object.keys(req.body).sort().join(',')!=='claim,packet')return res.status(400).json({error:'invalid envelope'});
 const raw=JSON.stringify(req.body);if(Buffer.byteLength(raw)>32768)return res.status(413).json({error:'too large'});
 running++;
 const child=spawn(process.execPath,['--max-old-space-size=384',fileURLToPath(new URL('./verify-worker.mjs',import.meta.url))],{
   env:{...Object.fromEntries(['PATH','VERITY_TRUST_FILE','VERITY_VKEY_FILE','VERITY_VKEY_SHA256'].map(k=>[k,process.env[k]]).filter(([,v])=>v!==undefined))},stdio:['pipe','pipe','pipe']
 });
 let output='',done=false;
 const finish=(status,body)=>{if(done)return;done=true;clearTimeout(timer);running--;if(!res.destroyed)res.status(status).json(body)};
 const timer=setTimeout(()=>{child.kill('SIGKILL');finish(503,{error:'verification timeout'})},12000);
 child.stdin.on('error',()=>{});child.stdout.on('data',s=>{output+=s;if(output.length>4096){child.kill('SIGKILL');finish(503,{error:'invalid verifier response'})}});
 child.stderr.resume();child.on('error',()=>finish(503,{error:'verifier unavailable'}));
 child.on('close',code=>{if(code!==0)return finish(503,{error:'verification unavailable'});try{finish(200,JSON.parse(output))}catch{finish(503,{error:'invalid verifier response'})}});
 child.stdin.end(raw);
 res.on('close',()=>{if(!done){child.kill('SIGKILL');finish(503,{error:'client closed'})}});
});
app.use((_req,res)=>res.status(404).json({error:'not found'}));
app.use((err,_req,res,_next)=>res.status(err.type==='entity.too.large'?413:400).json({error:'invalid request'}));
const server=app.listen(Number(process.env.PORT??8080),process.env.HOST??'127.0.0.1',()=>console.log('Verity verifier listening'));
server.requestTimeout=15000;server.headersTimeout=10000;server.keepAliveTimeout=5000;server.maxHeadersCount=32;
for(const s of ['SIGTERM','SIGINT'])process.on(s,()=>server.close(()=>process.exit(0)));
