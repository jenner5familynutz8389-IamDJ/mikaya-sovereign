'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),tls=require('node:tls'),assert=require('node:assert/strict'),cp=require('node:child_process');
async function run(){
 process.umask(0o077);
 const d=fs.mkdtempSync(path.join(os.tmpdir(),'hybrid-mtls-lab-'));
 let server;
 try{
 function cert(name){const key=path.join(d,name+'.key'),crt=path.join(d,name+'.crt');cp.execFileSync('openssl',['req','-x509','-newkey','ed25519','-keyout',key,'-out',crt,'-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],{stdio:'ignore',timeout:10000});return {key:fs.readFileSync(key),cert:fs.readFileSync(crt)}}
 const a=cert('server'),b=cert('client'),bad=cert('untrusted');
 const common={minVersion:'TLSv1.3',maxVersion:'TLSv1.3',ecdhCurve:'X25519MLKEM768'};
 server=tls.createServer({...common,...a,ca:b.cert,requestCert:true,rejectUnauthorized:true},s=>{s.on('error',()=>{});if(s.authorized)s.end('VERIFIED');else s.destroy()});
 server.on('tlsClientError',()=>{});
 await new Promise((res,rej)=>{server.once('error',rej);server.listen(0,'127.0.0.1',res)});
 const port=server.address().port;
 async function call(extra={}){return new Promise(resolve=>{let data='',authorized=false,protocol=null,done=false;const finish=()=>{if(!done){done=true;clearTimeout(timer);s.destroy();resolve({accepted:data==='VERIFIED'&&authorized,protocol})}};const s=tls.connect({host:'127.0.0.1',servername:'localhost',port,...common,...b,ca:a.cert,rejectUnauthorized:true,...extra});const timer=setTimeout(finish,3000);s.on('secureConnect',()=>{authorized=s.authorized;protocol=s.getProtocol()});s.on('data',x=>data+=x.toString());s.on('end',finish);s.on('error',finish);s.on('close',finish)})}
 const ok=await call();assert.equal(ok.accepted,true);assert.equal(ok.protocol,'TLSv1.3');
 const wrongClient=await call(bad),wrongServer=await call({ca:bad.cert}),classical=await call({ecdhCurve:'X25519'}),noCert=await call({key:undefined,cert:undefined});
 for(const r of [wrongClient,wrongServer,classical,noCert])assert.equal(r.accepted,false);
 return {schema:'mikaya.public-hybrid-tls-lab.v1',mode:'DISPOSABLE_LOOPBACK_FIXTURE',tls13:true,configuredGroup:'X25519MLKEM768',mutualAuthentication:true,wrongClientRejected:true,wrongServerRejected:true,classicalOnlyRejected:true,missingClientCertificateRejected:true,productionTransportChanged:false}
 }finally{if(server)await new Promise(r=>server.close(r));fs.rmSync(d,{recursive:true,force:true})}
}
if(require.main===module)run().then(r=>console.log(JSON.stringify(r,null,2))).catch(e=>{console.error('HYBRID_LAB_FAILED',e.code||e.name);process.exitCode=1});
module.exports={run};
