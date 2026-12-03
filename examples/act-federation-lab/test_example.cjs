'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {run,publicReceipt}=require('./example.cjs');
test('public receipt rejects unknown fields and private data',()=>{assert.throws(()=>publicReceipt({password:'not-a-real-secret'}));assert.throws(()=>publicReceipt({schema:'mikaya.public-lab.v1',mode:'DISPOSABLE_LOCAL_FIXTURE',checks:{invite:true,wrongPin:true,reply:true,replayedReply:true,dot:true,sha256:true,tamper:true,scope:true},externalAdmission:false,paymentAuthorized:false,privateKey:'bad'}))});
test('complete example verifies both useful computations and non-admission',()=>{const r=run();assert.equal(r.externalAdmission,false);assert.equal(r.paymentAuthorized,false);assert.ok(Object.values(r.checks).every(v=>v===true));assert.equal(Object.keys(r.checks).length,8);assert.equal(r.mode,'DISPOSABLE_LOCAL_FIXTURE');assert.equal(JSON.stringify(r).includes('PRIVATE KEY'),false)});
