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
 const attachments=await readAttachments([],[local],store,signal);
 const {cipher}=await signAndEncrypt(material,{sender,recipient,subject,body:'The requested file is attached.',attachments},
  ({review,...request})=>call(wasm.software_sign,{encryptedSecret:own.encryptedSecret,password,request}),{
   signal,createWorker(){
    const thread=new Worker(new URL('./signing-worker-node.mjs',import.meta.url));
    const worker={postMessage:value=>thread.postMessage(value),terminate:()=>thread.terminate()};
    thread.on('message',data=>worker.onmessage({data}));thread.on('error',error=>worker.onerror(error));
    return worker;
   },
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
