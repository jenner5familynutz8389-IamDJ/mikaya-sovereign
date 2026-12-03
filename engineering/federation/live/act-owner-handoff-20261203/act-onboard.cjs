'use strict';
/* Local-only ACT onboarding preparation. The existing broker remains authoritative. */
const fs=require('node:fs'), path=require('node:path'), crypto=require('node:crypto');
const SHA=/^[a-f0-9]{64}$/;
const CAPS=['compute.dot.v1','compute.sha256.v1'];
const fields=(x,ks)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join('|')===ks.slice().sort().join('|');
function need(ok,why){if(!ok)throw Error(why)}
function canonical(x){if(Array.isArray(x))return '['+x.map(canonical).join(',')+']';if(x&&typeof x==='object')return '{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+canonical(x[k])).join(',')+'}';return JSON.stringify(x)}
function sha(x){return crypto.createHash('sha256').update(x).digest('hex')}
function template(){return {schema:'mikaya.act.local-onboarding.v1',role:'ACT-OMEGA',nodeId:null,nodeDirectory:null,platform:null,releaseSha256:null,mikayaFingerprint:null,capabilities:[...CAPS],route:{type:null,httpsOrigin:null,tlsCertificateSha256:null,enabled:false}}}
function inspect(c){
 need(fields(c,Object.keys(template()))&&c.schema===template().schema&&c.role==='ACT-OMEGA','unexpected config fields or role');
 need(fields(c.route,Object.keys(template().route))&&c.route.enabled===false,'route must remain disabled during onboarding');
 need(Array.isArray(c.capabilities)&&c.capabilities.length>=1&&new Set(c.capabilities).size===c.capabilities.length&&c.capabilities.every(x=>CAPS.includes(x)),'unsupported capability');
 const checks=[['nodeId',c.nodeId,x=>typeof x==='string'&&/^[A-Za-z0-9_-]{2,64}$/.test(x)],['nodeDirectory',c.nodeDirectory,x=>typeof x==='string'&&path.isAbsolute(x)&&path.normalize(x)===x&&x!=='/'],['platform',c.platform,x=>typeof x==='string'&&/^(android:[0-9]{2}|linux:(aarch64|x86_64)|windows:x86_64)$/.test(x)],['releaseSha256',c.releaseSha256,x=>typeof x==='string'&&SHA.test(x)],['mikayaFingerprint',c.mikayaFingerprint,x=>typeof x==='string'&&SHA.test(x)],['route.type',c.route.type,x=>['restricted-overlay','private-lan'].includes(x)],['route.httpsOrigin',c.route.httpsOrigin,x=>{try{const u=new URL(x);return u.protocol==='https:'&&!u.username&&!u.password&&u.pathname==='/'&&!u.search&&!u.hash&&u.hostname!=='0.0.0.0'&&u.hostname!=='[::]'&&(x===u.origin||x===u.origin+'/')}catch{return false}}],['route.tlsCertificateSha256',c.route.tlsCertificateSha256,x=>typeof x==='string'&&SHA.test(x)]];
 const missing=[];for(const [name,value,valid] of checks){if(value===null)missing.push(name);else need(valid(value),'invalid '+name)}
 return {schema:'mikaya.act.onboarding-status.v1',ready:missing.length===0,missing,routeEnabled:false,executionAuthorized:false,hardwareAttested:false,paymentAuthorized:false,scope:'configuration review only'};
}
function checkDir(dir){need(path.isAbsolute(dir)&&path.normalize(dir)===dir,'absolute private directory required');const st=fs.lstatSync(dir);need(st.isDirectory()&&!st.isSymbolicLink()&&st.uid===process.getuid()&&!(st.mode&0o077)&&fs.realpathSync(dir)===dir,'unsafe private directory')}
function readPrivate(dir,name,max=16384){checkDir(dir);const p=path.join(dir,name),fd=fs.openSync(p,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);try{const st=fs.fstatSync(fd);need(st.isFile()&&st.uid===process.getuid()&&st.nlink===1&&!(st.mode&0o077)&&st.size<=max,'unsafe local file');const b=fs.readFileSync(fd);need(b.length===st.size,'file changed');return b}finally{fs.closeSync(fd)}}
function put(dir,name,bytes){checkDir(dir);const fd=fs.openSync(path.join(dir,name),'wx',0o600);try{fs.writeFileSync(fd,bytes);fs.fsyncSync(fd)}finally{fs.closeSync(fd)}const d=fs.openSync(dir,'r');try{fs.fsyncSync(d)}finally{fs.closeSync(d)}}
function prepare(dir){need(path.isAbsolute(dir)&&path.normalize(dir)===dir,'absolute private directory required');const par=path.dirname(dir);need(fs.realpathSync(par)===par,'symlinked parent refused');fs.mkdirSync(dir,{mode:0o700});put(dir,'operator.json',JSON.stringify(template(),null,2)+'\n');return inspect(template())}
function intent(c){need(inspect(c).ready,'complete the local configuration first');return {schema:'mikaya.act.human-review-intent.v1',configSha256:sha(canonical(c)),nonce:crypto.randomBytes(32).toString('hex'),createdAtMs:Date.now(),action:'request-scoped-federation-review',role:'ACT-OMEGA',executionAuthorized:false,routeEnabled:false,paymentAuthorized:false,hardwareAttested:false}}
function verifyIntent(dir,expectedPin){
 need(SHA.test(expectedPin),'independently trusted human public PEM digest required');
 const c=JSON.parse(readPrivate(dir,'operator.json'));need(inspect(c).ready,'incomplete local configuration');
 const raw=readPrivate(dir,'intent.json'),i=JSON.parse(raw),pub=readPrivate(dir,'human-public.pem',4096),sig=readPrivate(dir,'intent.sig',64);
 need(raw.equals(Buffer.from(canonical(i)+'\n'))&&fields(i,Object.keys(intent(c)))&&i.schema==='mikaya.act.human-review-intent.v1'&&i.configSha256===sha(canonical(c))&&SHA.test(i.nonce)&&Number.isSafeInteger(i.createdAtMs)&&i.createdAtMs<=Date.now()&&Date.now()-i.createdAtMs<=86400000&&i.role==='ACT-OMEGA'&&i.action==='request-scoped-federation-review'&&i.routeEnabled===false&&i.executionAuthorized===false&&i.paymentAuthorized===false&&i.hardwareAttested===false,'stale or changed intent');
 need(sha(pub)===expectedPin&&sig.length===64,'human key or signature mismatch');
 const key=crypto.createPublicKey(pub);need(key.asymmetricKeyType==='ed25519'&&crypto.verify(null,raw,key,sig),'invalid human signature');
 return {verified:true,approvalSha256:sha(raw),signatureSha256:sha(sig),configSha256:i.configSha256,executionAuthorized:false,routeEnabled:false,independentIdentityAttestation:false};
}
function main(args){const [cmd,dir,pin,...rest]=args;need(dir&&!rest.length&&(!pin||cmd==='verify-intent'),'usage: prepare|check|intent DIR or verify-intent DIR TRUSTED_HUMAN_PUBLIC_PEM_SHA256');process.umask(0o077);let r;
 if(cmd==='prepare')r=prepare(dir);
 else if(cmd==='check')r=inspect(JSON.parse(readPrivate(dir,'operator.json')));
 else if(cmd==='intent'){const c=JSON.parse(readPrivate(dir,'operator.json'));const i=intent(c);put(dir,'intent.json',canonical(i)+'\n');r={created:true,configSha256:i.configSha256,executionAuthorized:false}}
 else if(cmd==='verify-intent')r=verifyIntent(dir,pin);
 else throw Error('unknown command');
 console.log(JSON.stringify(r));if(cmd==='check'&&r.ready===false)process.exitCode=3
}
module.exports={template,inspect,prepare,intent,verifyIntent,canonical};
if(require.main===module)try{main(process.argv.slice(2))}catch(e){console.error('ACT_ONBOARD_HOLD: '+e.message);process.exitCode=2}
