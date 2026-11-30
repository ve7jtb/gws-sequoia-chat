import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Worker} from 'node:worker_threads';
import * as wasm from '../app/wasm/sequoia_iwa_verify.js';
import {createLocalFileStore} from '../app/local-files/store.js';
import {operateLocalFile} from '../app/local-files/crypto.js';
import {attachmentBytes,readAttachments} from '../app/local-files/attachments.js';
import {createComposeReviews} from '../app/compose-review.js';
import {b64,bytes64,readMessage} from '../app/message-mime.js';
import {signAndEncrypt} from '../app/signing-session.js';

function createWorker(){
 const thread=new Worker(new URL('./signing-worker-node.mjs',import.meta.url));
 const worker={postMessage:value=>thread.postMessage(value),terminate:()=>thread.terminate()};
 thread.on('message',data=>worker.onmessage({data}));
 thread.on('error',error=>worker.onerror(error));
 return worker;
}

test('attachment limits are checked across both sources and stale or cancelled reads wipe plaintext',async()=>{
 const controller=new AbortController(),{signal}=controller;
 const local={id:'local',name:'letter.txt',size:1};
 const oversized=new File([new Uint8Array(attachmentBytes)],'large.bin');
 const store={open:()=>assert.fail('No decryption before the size check')};
 await assert.rejects(readAttachments([oversized],[local],store,signal),/128 KiB/);
 const changed=Uint8Array.of(11,12);
 await assert.rejects(readAttachments([],[local],{async open(){return {name:local.name,plain:changed};}},signal),/changed/);
 assert.deepEqual(changed,Uint8Array.of(0,0));
 const cancelled=Uint8Array.of(13);
 await assert.rejects(readAttachments([],[local],{
  async open(){controller.abort();return {name:local.name,plain:cancelled};},
 },signal),/aborted/);
 assert.equal(cancelled[0],0);
});

test('Local files produces a verified OpenPGP bundle offline and reimports its exact attachment encrypted at rest',async()=>{
 await wasm.default({module_or_path:await readFile(new URL('../app/wasm/sequoia_iwa_verify_bg.wasm',import.meta.url))});
 const state={vaultId:crypto.randomUUID(),unlocked:true,items:[]},rows=new Map();
 const store=createLocalFileStore({
  snapshot:()=>state,async assertCurrent(){},async replaceItems(items){state.items=items;},
 },{
  operate:(op,input)=>operateLocalFile(wasm,op,input),
  storage:{async list(){return [...rows.values()];},async add(row){rows.set(row.id,row);},async read(_vault,id){return rows.get(id);}},
 });
 const plain=Uint8Array.of(0,127,128,255),name='original.bin';
 const fileId=await store.add(new File([plain],name));
 const [local]=await store.list();
 assert.equal(local.id,fileId);
 const {signal}=new AbortController();
 const mixed=await readAttachments([new File(['ordinary'],'disk.txt')],[local],store,signal);
 assert.deepEqual(mixed,[{name:'disk.txt',data:btoa('ordinary')},{name,data:b64(plain)}]);
 const call=(fn,input)=>JSON.parse(fn(JSON.stringify(input)));
 const password='Disposable fixture password',sender='sender@example.invalid',recipient='recipient@example.invalid';
 const generate=(email,name)=>call(wasm.software_generate,{profile:'level3',email,name,password});
 const own=generate(sender,'Sender'),peer=generate(recipient,'Recipient');
 const review='a'.repeat(48),subject='File: '+name;
 const service='Local files';
 const reviews=createComposeReviews({certificateStore:{async assertContact(){}}});
 const material=await reviews.prepare({
  review,senderEmail:sender,senderCertificate:own.public.certificate,signingFingerprint:own.public.signingFingerprint,
 },{email:recipient,certificate:peer.public.certificate,fingerprint:peer.public.fingerprint},{
  account:sender,subject,service,space:service,identity:{provider:'software',profile:'level3',version:6,pqSigning:true},
 });
 assert.equal(material.encryptToSelf,true);
 const attachments=await readAttachments([],[local],store,signal);
 const {cipher}=await signAndEncrypt(material,{sender,recipient,subject,body:'The requested file is attached.',attachments},
  ({review,...request})=>call(wasm.software_sign,{encryptedSecret:own.encryptedSecret,password,request}),{
   signal,createWorker,
  });
 await reviews.complete(review,cipher);
 assert.deepEqual(await reviews.exportPgp(review,sender,true),{cipher});
 await assert.rejects(reviews.exportPgp(review,sender,true),/consumed/);
 const packetId=await store.add(new File([bytes64(cipher)],name+'.pgp'));
 assert.deepEqual((await store.open(packetId)).plain,bytes64(cipher));
 const request=call(wasm.prepare_decryption,{requestId:'B'.repeat(64),cipher,recipientCertificate:peer.public.certificate,
  recipientKey:peer.public.recipientKey,purpose:'message'});
 const opened=call(wasm.finalize_decryption,call(wasm.software_decapsulate,{encryptedSecret:peer.encryptedSecret,password,request}));
 const verified=await readMessage({...opened,encrypted:true,expectedEmail:sender,expectedFingerprint:own.public.fingerprint,recipient},{
  certificates:[own.public.certificate],bindings:[{email:sender,fingerprint:own.public.fingerprint}],saved:[],
 },input=>call(wasm.verify_detached,input));
 assert.equal(verified.verified,true);
 assert.equal(verified.certificateTrust,'trusted');
 assert.equal(verified.signatures[0].pqSigning,true);
 assert.deepEqual(verified.attachments,[{name,size:plain.length,data:b64(plain)}]);
 const imported=await store.add(new File([bytes64(verified.attachments[0].data)],name));
 assert.deepEqual((await store.open(imported)).plain,plain);
 assert.equal(rows.get(imported).fileBox.size,plain.length+16);
});

test('sender copies decrypt for the sender and peer in v6, v4 and LibrePGP v5',async()=>{
 await wasm.default({module_or_path:await readFile(new URL('../app/wasm/sequoia_iwa_verify_bg.wasm',import.meta.url))});
 const call=(fn,input)=>JSON.parse(fn(JSON.stringify(input)));
 const password='Disposable sender-copy fixture',sender='sender@example.invalid',recipient='recipient@example.invalid';
 const generate=(email,profile)=>call(wasm.software_generate,{profile,email,name:'Sender copy fixture',password});
 const seal=(own,peer,recipient,encryptToSelf)=>signAndEncrypt({
  review:'b'.repeat(48),senderCertificate:own.public.certificate,signingFingerprint:own.public.signingFingerprint,
  recipientEmail:recipient,recipientCertificate:peer.public.certificate,recipientFingerprint:peer.public.fingerprint,
  senderEmail:sender,subject:'Sender copy',service:'Gmail',softwareProfile:own.public.profile,encryptToSelf,
 },{sender,recipient,subject:'Sender copy',body:'One payload',attachments:[]},
  ({review,...request})=>call(wasm.software_sign,{encryptedSecret:own.encryptedSecret,password,request}),{createWorker});

 const match=(cipher,keys)=>call(wasm.match_recipients,{cipher,candidates:keys.map((key,i)=>({id:String(i),certificate:key.public.certificate}))});
 const open=(cipher,key)=>{
  const request=call(wasm.prepare_decryption,{requestId:'C'.repeat(64),cipher,recipientCertificate:key.public.certificate,
   recipientKey:key.public.recipientKey,purpose:'message'});
  return call(wasm.finalize_decryption,call(wasm.software_decapsulate,{encryptedSecret:key.encryptedSecret,password,request}));
 };
 const v6=generate(sender,'level3');
 for(const [own,profile] of [[v6,'level3'],[v6,'level3-v4-classical'],[generate(sender,'level3-v4-hybrid'),'level3-v4-hybrid'],[generate(sender,'level3-v5-hybrid'),'level3-v5-hybrid']]){
  const peer=generate(recipient,profile);
  const {cipher}=await seal(own,peer,recipient,true);
  assert.deepEqual(match(cipher,[own,peer]).matches.map(item=>item.id),['0','1']);
  const opened=open(cipher,own);
  assert.equal(opened.raw,open(cipher,peer).raw);
  const policy={certificates:[own.public.certificate],bindings:[{email:sender,fingerprint:own.public.fingerprint}],saved:[]};
  const packet={...opened,expectedEmail:sender,expectedFingerprint:own.public.fingerprint,recipient:sender};
  const verify=input=>call(wasm.verify_detached,input);
  assert.equal((await readMessage({...packet,ownCopy:true},policy,verify)).text.trim(),'One payload');
  await assert.rejects(readMessage(packet,policy,verify),/recipient/);
 }
 const peer=generate(recipient,'level3');
 const {cipher}=await seal(v6,peer,recipient,false);
 assert.deepEqual(match(cipher,[v6,peer]).matches.map(item=>item.id),['1']);
 assert.throws(()=>open(cipher,v6));
 const {cipher:self}=await seal(v6,v6,sender,true);
 assert.equal(match(self,[v6]).matches.length,1);
 assert.ok(open(self,v6).raw);
});

test('two personal keys and two contacts independently open and verify the same exported file',async()=>{
 await wasm.default({module_or_path:await readFile(new URL('../app/wasm/sequoia_iwa_verify_bg.wasm',import.meta.url))});
 const call=(fn,input)=>JSON.parse(fn(JSON.stringify(input)));
 const password='Temporary file export fixture',sender='owner@example.invalid';
 const emails=[sender,sender,'first@example.invalid','second@example.invalid'];
 for(const profile of ['level3','level3-v5-hybrid']){
  const keys=emails.map(email=>call(wasm.software_generate,{profile,email,name:'Files fixture',password}));
  const [own,...rest]=keys;
  const material={review:'c'.repeat(48),subject:'File transfer',senderEmail:sender,senderCertificate:own.public.certificate,
   signingFingerprint:own.public.signingFingerprint,recipientEmail:sender,recipientCertificate:own.public.certificate,
   recipientFingerprint:own.public.fingerprint,softwareProfile:profile,encryptToSelf:false,
   additionalRecipients:rest.map((key,i)=>({email:emails[i+1],fingerprint:key.public.fingerprint,certificate:key.public.certificate}))};
  const data=b64(Uint8Array.of(0,128,255));
  const {cipher}=await signAndEncrypt(material,{sender,recipient:sender,subject:material.subject,body:'Review file',
   fileRecipients:[...new Set(emails)],attachments:[{name:'sample.bin',data}]},
   ({review,...request})=>call(wasm.software_sign,{encryptedSecret:own.encryptedSecret,password,request}),{createWorker});
  for(const [i,key] of keys.entries()){
   const request=call(wasm.prepare_decryption,{requestId:'D'.repeat(64),cipher,recipientCertificate:key.public.certificate,recipientKey:key.public.recipientKey,purpose:'message'});
   const packet=call(wasm.finalize_decryption,call(wasm.software_decapsulate,{encryptedSecret:key.encryptedSecret,password,request}));
   const result=await readMessage({...packet,expectedEmail:sender,expectedFingerprint:own.public.fingerprint,recipient:emails[i]},
    {certificates:[own.public.certificate],bindings:[{email:sender,fingerprint:own.public.fingerprint}],saved:[]},input=>call(wasm.verify_detached,input));
   assert.equal(result.verified,true);assert.equal(result.attachments[0].data,data);
  }
 }
});
