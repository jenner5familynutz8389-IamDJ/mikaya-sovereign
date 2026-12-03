'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const fed=require('./federation-node.cjs'),mesh=require('./mesh-invite.cjs'),compat=require('./act-backend-compat.cjs');
const names=['invite','wrongPin','reply','replayedReply','dot','sha256','tamper','scope'];
function exact(o,k){return o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join('|')===k.slice().sort().join('|')}
function publicReceipt(r){assert.ok(exact(r,['schema','mode','checks','externalAdmission','paymentAuthorized']));assert.equal(r.schema,'mikaya.public-lab.v1');assert.equal(r.mode,'DISPOSABLE_LOCAL_FIXTURE');assert.equal(r.externalAdmission,false);assert.equal(r.paymentAuthorized,false);assert.ok(exact(r.checks,names));for(const n of names)assert.equal(r.checks[n],true);return {schema:r.schema,mode:r.mode,checks:Object.fromEntries(names.map(n=>[n,true])),externalAdmission:false,paymentAuthorized:false}}
function run(){
 process.umask(0o077);
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'act-public-lab-'));
 try{
 const a=path.join(root,'mi'),b=path.join(root,'act');
 const A=fed.initNode(a,'MIKAYA','example-mi'),B=fed.initNode(b,'ACT-OMEGA','example-act');
 const m=fed.loadNode(a),w=fed.loadNode(b),now=Date.now(),checks={};
 const invite=mesh.makeInvite({dir:a,invitedOwner:'ACT-OMEGA',nowMs:now});
 checks.invite=mesh.verifyInvite({invite,expectedFingerprint:A.fingerprint,nowMs:now}).verified;
 assert.throws(()=>mesh.verifyInvite({invite,expectedFingerprint:B.fingerprint,nowMs:now}));checks.wrongPin=true;
 const reply=mesh.makeReply({dir:b,invite,expectedInviterFingerprint:A.fingerprint,nowMs:now+1});
 const verified=mesh.verifyReply({invite,reply,expectedInviterFingerprint:A.fingerprint,expectedResponderFingerprint:B.fingerprint,nowMs:now+2});
 checks.reply=verified.verified&&!verified.enrolled;
 const other=mesh.makeInvite({dir:a,invitedOwner:'ACT-OMEGA',nowMs:now});
 assert.throws(()=>mesh.verifyReply({invite:other,reply,expectedInviterFingerprint:A.fingerprint,expectedResponderFingerprint:B.fingerprint,nowMs:now+2}));checks.replayedReply=true;
 const sign=(k,kind,o)=>({...o,signature:crypto.sign(null,Buffer.from('MIKAYA-INDEPENDENT-FEDERATION/1\n'+kind+'\n'+fed.canonical(o)),k).toString('base64')});
 function fixture(capability,payload){
 const job={schema:'mikaya.federation.job.v1',id:crypto.randomBytes(16).toString('hex'),capability,payload};
 const req=sign(m.privateKey,'REQ',{schema:'mikaya.federation.request.v1',from:A.fingerprint,to:B.fingerprint,method:'POST',route:'/v1/task',bodySha256:fed.sha(fed.canonical(job)),nonce:crypto.randomBytes(16).toString('hex'),issuedAtMs:now});
 const body={schema:'mikaya.federation.result.v1',jobId:job.id,capability,workerFingerprint:B.fingerprint,requestSha256:fed.sha(fed.canonical(job)),result:fed.computeJob(job)};
 const auth=sign(w.privateKey,'RES',{schema:'mikaya.federation.response.v1',from:B.fingerprint,to:A.fingerprint,inReplyTo:req.nonce,bodySha256:fed.sha(fed.canonical(body)),issuedAtMs:now+3});
 return {request:{auth:req,body:job},response:{auth,body},ownerPublicKey:m.publicKey,actPublicKey:w.publicKey,expectedActFingerprint:B.fingerprint,nowMs:now+4};
 }
 const dot=fixture('compute.dot.v1',{a:[1,2,3],b:[4,5,6]});
 checks.dot=compat.verifyDeterministicReceipt(dot).result===32;
 const sh=fixture('compute.sha256.v1',{challengeHex:'ab'.repeat(32)});
 checks.sha256=compat.verifyDeterministicReceipt(sh).result===crypto.createHash('sha256').update(Buffer.from('ab'.repeat(32),'hex')).digest('hex');
 dot.response.body.result=999;assert.throws(()=>compat.verifyDeterministicReceipt(dot));checks.tamper=true;
 assert.throws(()=>fed.computeJob({...dot.request.body,capability:'shell.exec'}));
 checks.scope=verified.enrolled===false&&verified.walletEnabled===false&&compat.verifyDeterministicReceipt(sh).executionAuthorized===false;
 return publicReceipt({schema:'mikaya.public-lab.v1',mode:'DISPOSABLE_LOCAL_FIXTURE',checks,externalAdmission:false,paymentAuthorized:false});
 }finally{fs.rmSync(root,{recursive:true,force:true})}
}
module.exports={run,publicReceipt};
if(require.main===module){try{console.log(JSON.stringify(run(),null,2))}catch(e){console.error('PUBLIC_LAB_FAILED');process.exitCode=1}}
