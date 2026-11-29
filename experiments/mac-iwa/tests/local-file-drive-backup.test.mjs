import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Worker} from 'node:worker_threads';
import * as wasm from '../app/wasm/sequoia_iwa_verify.js';
import {b64,bytes,random} from '../app/vault/core.js';
import {createLocalFileStore} from '../app/local-files/store.js';
import {operateLocalFile} from '../app/local-files/crypto.js';
import {createFileBackup,eligibleBackupMethods,sealRecoveryKey,unlockFileBackup,verifyFileBackup} from '../app/local-files/drive-backup.js';
import {signDetached} from '../app/signing-session.js';
import {wrapLevel5,openLevel5} from '../app/vault/level5.js';
import {createDriveFiles,DRIVE_SCOPE} from '../app/drive-files.js';

await wasm.default({module_or_path:await readFile(new URL('../app/wasm/sequoia_iwa_verify_bg.wasm',import.meta.url))});
const encode=new TextEncoder(),decode=new TextDecoder();
const call=(fn,input)=>JSON.parse(fn(JSON.stringify(input)));

function vaultStore(){
 const state={vaultId:crypto.randomUUID(),unlocked:true,items:[]},records=new Map();
 const store=createLocalFileStore({
  snapshot:()=>state,async assertCurrent(){if(!state.unlocked)throw Error('Vault locked.');},
  async replaceItems(items){state.items=items;},
 },{
  operate:(op,input)=>operateLocalFile(wasm,op,input),
  storage:{
   async list(vault){return [...records.values()].filter(row=>row.vaultId===vault);},
   async read(vault,id){return records.get(vault+id);},
   async add(row){records.set(row.vaultId+row.id,row);},
  },
 });
 return {state,store,records};
}

test('signed index is selective, rejects tampering and restores into a different vault with an exact source credential',async()=>{
 const source=vaultStore(),destination=vaultStore();
 const original='Private file content';
 await source.store.add(new File([original],'private-name.md'));
 await source.store.add(new File(['other text'],'second.txt'));
 const password='Disposable fixture password';
 const identity=call(wasm.software_generate,{profile:'level3',email:'backup@example.invalid',name:'Backup fixture',password});
 const {certificate,fingerprint}=identity.public;
 const signer={
  fingerprint,
  async sign(payload){
   const {signature}=await signDetached({
    review:'a'.repeat(48),softwareProfile:'level3',senderCertificate:certificate,
    senderEmail:'backup@example.invalid',signingFingerprint:identity.public.signingFingerprint,
   },payload,({review,...request})=>call(wasm.software_sign,{encryptedSecret:identity.encryptedSecret,password,request}),{
    createWorker(){
     const thread=new Worker(new URL('./signing-worker-node.mjs',import.meta.url));
     const worker={postMessage:value=>thread.postMessage(value),terminate:()=>thread.terminate()};
     thread.on('message',data=>worker.onmessage({data}));
     thread.on('error',error=>worker.onerror(error));
     return worker;
    },
   });
   return signature;
  },
  async verify({payload,signature,expected}){
   const {signatures}=call(wasm.verify_detached,{certificates:[certificate],payload,signature});
   if(signatures.length!==1||signatures[0].status!=='valid'||signatures[0].fingerprint!==expected||
      !signatures[0].pqSigning)throw Error('Signature verification failed.');
  },
 };
 const secret=random(32),methodId=crypto.randomUUID(),hybridId=crypto.randomUUID();
 const credential={rpId:'isolated-app://fixture',credentialId:b64(random(40)),salt:b64(random(32)),serial:'123'};
 const hybrid={kind:'hybrid',serial:'321',recipientKey:identity.public.recipientKey};
 const plan={vaultId:source.state.vaultId,methods:eligibleBackupMethods({wrappers:[
  {id:methodId,type:'prf',binding:credential},{id:hybridId,type:'piv',binding:hybrid},
  {id:crypto.randomUUID(),type:'piv',binding:{kind:'ecdh'}},
 ]})};
 assert.equal(plan.methods.length,2);
 let authenticatorCalls=0;
 const recovery={
  async plan(){return plan;},async check(){},
  async wrap(header,method,key){
   if(method.type==='piv'){
    const result=call(wasm.wrap_vault_key,{certificate,secret:b64(key),vaultId:header.backupId,wrapperId:method.id});
    assert.equal(result.recipientKey,method.binding.recipientKey);
    return {...method,binding:{...method.binding,cipher:result.cipher}};
   }
   return {...method,box:await sealRecoveryKey(header,method,secret,key)};
  },
  async open(header,method){
   authenticatorCalls++;
   if(method.type==='piv'){
    const request=call(wasm.prepare_decryption,{cipher:method.binding.cipher,recipientCertificate:certificate,
     recipientKey:method.binding.recipientKey,purpose:'vault',requestId:'B'.repeat(64)});
    const shares=call(wasm.software_decapsulate,{encryptedSecret:identity.encryptedSecret,password,request});
    const opened=call(wasm.finalize_decryption,shares);
    const payload=JSON.parse(decode.decode(bytes(opened.raw)));
    assert.equal(payload.vaultId,header.backupId);
    assert.equal(payload.wrapperId,method.id);
    return bytes(payload.secret);
   }
   assert.equal(method.id,methodId);
   assert.deepEqual(method.binding,credential);
   return sealRecoveryKey(header,method,secret);
  },
 };
 const files=new Map(),calls=[];
 let manifest,uploads=0,reads=0;
 const drive={
  async createFileBackupFolder(){return 'drive_folder';},
  async uploadFileBackup(folder,backup,id,cipher){
   const remote='file_'+(++uploads);
   assert.equal(folder,'drive_folder');
   assert(!decode.decode(cipher).includes(original));
   files.set(remote,cipher);calls.push('file');return remote;
  },
  async uploadFileBackupIndex(folder,backup,data){
   assert(!decode.decode(data).includes('private-name.md'));
   assert(!decode.decode(data).includes(original));
   manifest=JSON.parse(decode.decode(data));calls.push('index');
  },
  async downloadFileBackup(folder,backup,id,expectedBytes,signal){
   reads++;
   assert.equal(folder,'drive_folder');
   assert.equal(backup,manifest.header.backupId);
   assert.equal(files.get(id).length,expectedBytes);
   return files.get(id);
  },
 };
 assert.equal(await createFileBackup({store:source.store,drive,recovery,signer}),2);
 assert.deepEqual(calls,['file','file','index']);
 assert.equal(manifest.header.methods.length,2);
 assert(!JSON.stringify(manifest).includes(b64(secret)));
 await assert.rejects(verifyFileBackup(manifest,'different_folder',signer),/Invalid/);
 await assert.rejects(verifyFileBackup(manifest,'drive_folder',{...signer,fingerprint:'B'.repeat(64)}),/fingerprint/);
 const adulterated=structuredClone(manifest);
 adulterated.header.methods[0].binding.credentialId=b64(random(40));
 await assert.rejects(verifyFileBackup(adulterated,'drive_folder',signer),/Signature/);
 assert.equal(authenticatorCalls,0);
 await assert.rejects(unlockFileBackup({},methodId,{store:destination.store,recovery}),/Verify/);
 const reviewed=await verifyFileBackup(manifest,'drive_folder',signer);
 await assert.rejects(unlockFileBackup(reviewed,'local',{store:destination.store,recovery}),/source backup/);
 const sameVault=await unlockFileBackup(reviewed,'local',{store:source.store,recovery});
 assert.equal(sameVault.files.length,2);sameVault.close();
 await assert.rejects(unlockFileBackup(reviewed,'other-credential',{store:destination.store,recovery}),/recovery method/);
 const viaPiv=await unlockFileBackup(reviewed,hybridId,{store:destination.store,recovery});
 assert.equal(viaPiv.files.length,2);
 viaPiv.close();
 const opened=await unlockFileBackup(reviewed,methodId,{store:destination.store,recovery});
 assert.equal(authenticatorCalls,2);
 assert.equal(reads,0);
 assert.deepEqual(opened.files.map(file=>file.name),['private-name.md','second.txt']);
 const remoteFile=[...files.keys()][0],cipher=files.get(remoteFile);
 const bad=cipher.slice();bad[0]^=1;files.set(remoteFile,bad);
 await assert.rejects(opened.restore(opened.files[0].id,{drive}),/signed index/);
 assert.deepEqual(await destination.store.list(),[]);
 files.set(remoteFile,cipher);
 const controller=new AbortController();
 await assert.rejects(opened.restore(opened.files[0].id,{signal:controller.signal,drive:{
  async downloadFileBackup(){controller.abort();return cipher;}
 }}),/aborted/);
 assert.deepEqual(await destination.store.list(),[]);
 await opened.restore(opened.files[0].id,{drive});
 assert.equal(reads,2);
 const [restored]=await destination.store.list();
 assert.equal(restored.name,'private-name.md');
 assert.equal(decode.decode((await destination.store.open(restored.id)).plain),original);
 assert(!JSON.stringify([...destination.records.values()]).includes('private-name.md'));
 assert.equal((await source.store.list()).length,2);
 opened.close();
 await assert.rejects(opened.restore(opened.files[0].id,{drive}),/Unlock/);

 // A one-off PIV-only backup keeps all hybrid recipients and leaves enrollment intact.
 const secondHybrid={id:crypto.randomUUID(),type:'piv',binding:{...hybrid,serial:'322'}};
 const pivPlan={...plan,methods:[...plan.methods,secondHybrid]};
 const pivOnlyRecovery={
  ...recovery,async plan(){return pivPlan;},
  async wrap(header,method,key){
   assert.equal(method.type,'piv','PIV only must never ask for a PRF assertion');
   return recovery.wrap(header,method,key);
  },
 };
 const pivIds=[hybridId,secondHybrid.id];
 assert.equal(await createFileBackup({
  store:source.store,drive,recovery:pivOnlyRecovery,signer,hybridPivOnly:true,
  review(methods){assert.deepEqual(methods.map(method=>method.id),pivIds);return true;},
 }),2);
 assert.deepEqual(manifest.header.methods.map(method=>method.id),pivIds);
 assert.deepEqual(pivPlan.methods.map(method=>method.id),[methodId,...pivIds]);
 const pivIndex=await verifyFileBackup(manifest,'drive_folder',signer);
 await assert.rejects(unlockFileBackup(pivIndex,methodId,{store:destination.store,recovery}),/recovery method/);
 for(const id of pivIds){
  const review=await unlockFileBackup(pivIndex,id,{store:destination.store,recovery});
  assert.equal(review.files.length,2);
  review.close();
 }
 await assert.rejects(createFileBackup({
  store:source.store,signer,hybridPivOnly:true,
  recovery:{async plan(){return {...plan,methods:plan.methods.filter(method=>method.type==='prf')};}},
  drive:{createFileBackupFolder(){assert.fail('No backup folder should be created');}},
 }),/Enroll a hybrid PIV recovery method/);
 secret.fill(0);
});

test('Drive transport validates resumable upload locations and binds download to the expected folder, size and marker',async()=>{
 const backup=crypto.randomUUID(),file=crypto.randomUUID(),cipher=new Uint8Array(5*1024*1024+1);
 let meta,location='https://www.googleapis.com/upload/drive/v3/files?upload_id=authorized-session';
 const requests=[];
 const drive=createDriveFiles({fetcher:async(url,options)=>{
  requests.push(url);
  assert(url.startsWith('https://www.googleapis.com/'));
  assert.equal(options.headers.Authorization,'Bearer fixture');
  assert.equal(options.redirect,'error');
  if(url.includes('uploadType=resumable')){
   meta=JSON.parse(options.body);
   return new Response(null,{headers:{Location:location}});
  }
  if(options.method==='PUT'){
   assert.deepEqual(options.body,cipher);
   assert.equal(options.headers['Content-Range'],'bytes 0-'+(cipher.length-1)+'/'+cipher.length);
   return Response.json({id:'file1'});
  }
  if(url.endsWith('alt=media'))return new Response(cipher);
  return Response.json({id:'file1',size:String(cipher.length),parents:meta.parents,appProperties:meta.appProperties,mimeType:meta.mimeType});
 }});
 drive.connect({token:'fixture',expiresIn:60,scope:DRIVE_SCOPE});
 assert.equal(await drive.uploadFileBackup('folder',backup,file,cipher),'file1');
 assert.deepEqual(meta.parents,['folder']);assert.equal(meta.name,'file-'+file+'.enc');
 await assert.rejects(drive.downloadFileBackup('wrong_folder',backup,'file1',cipher.length),/signed backup/);
 assert.equal(requests.filter(url=>url.endsWith('alt=media')).length,0);
 assert.deepEqual(await drive.downloadFileBackup('folder',backup,'file1',cipher.length),cipher);
 location='https://other.invalid/upload/drive/v3/files?upload_id=stolen-session';
 await assert.rejects(drive.uploadFileBackup('folder',backup,file,cipher),/Unrecognized/);
 assert(!requests.some(url=>url.includes('other.invalid')));
});

test('Level 5 ML-KEM-1024 and P-384 both contribute to a backup recovery key',async()=>{
 const seed=random(120),kemPublic=b64(wasm.local_file_public(seed).subarray(0,1568));
 const curve={name:'ECDH',namedCurve:'P-384'};
 const cardEc=await crypto.subtle.generateKey(curve,true,['deriveBits']);
 const ecPublic=b64(await crypto.subtle.exportKey('spki',cardEc.publicKey));
 const {binding,secret}=await wrapLevel5({serial:'123',level5:{kemPublic,ecPublic}},
  input=>call(wasm.vault_mlkem1024_encapsulate,input));
 const header={vaultId:crypto.randomUUID(),backupId:crypto.randomUUID(),folderId:null};
 const method={id:crypto.randomUUID(),type:'piv',binding};
 const original=random(32);
 const wrapped={...method,box:await sealRecoveryKey(header,method,secret,original)};
 secret.fill(0);
 const ephemeral=wasm.local_file_public(random(120)).subarray(1568);
 const capsule=new Uint8Array(1624);
 capsule.set(bytes(binding.kemCiphertext));capsule.set(ephemeral,1568);
 const kem=wasm.local_file_decapsulate(seed,capsule).slice(0,32);
 const publicKey=await crypto.subtle.importKey('spki',bytes(binding.ecEphemeral),curve,false,[]);
 const ec=new Uint8Array(await crypto.subtle.deriveBits({name:'ECDH',public:publicKey},cardEc.privateKey,384));
 const recovered=await openLevel5(binding,async(op,request)=>{
  assert.equal(op,'chat-vault-level5-open');assert.deepEqual(request,binding);
  return {kemSecret:b64(kem),ecSecret:b64(ec)};
 });
 assert.deepEqual(await sealRecoveryKey(header,wrapped,recovered),original);
 await assert.rejects(sealRecoveryKey({...header,backupId:crypto.randomUUID()},wrapped,recovered),/authentication/);
 recovered.fill(0);original.fill(0);kem.fill(0);ec.fill(0);seed.fill(0);
});
