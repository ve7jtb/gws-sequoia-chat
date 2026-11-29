import {b64,bytes,random} from '../vault/core.js';
import {maxBytes,maxFiles} from './storage.js';

const format='sequoia-local-files-backup';
const encode=new TextEncoder(),decode=new TextDecoder('utf-8',{fatal:true});
const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const driveId=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{1,200}$/.test(value);
const hex256=/^[a-f0-9]{64}$/;
const fingerprint=/^[A-F0-9]{64}$/;
const verifiedIndexes=new WeakMap();
export const maxIndexBytes=2*1024*1024;
export const maxEncryptedFileBytes=maxBytes+16;

const json=value=>encode.encode(JSON.stringify(value));
const canonical=value=>JSON.stringify(value,(_,entry)=>entry&&typeof entry==='object'&&!Array.isArray(entry)
 ?Object.fromEntries(Object.keys(entry).sort().map(key=>[key,entry[key]])):entry);
const sha=async value=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',value)),byte=>byte.toString(16).padStart(2,'0')).join('');
const nameValid=name=>typeof name==='string'&&name.length>0&&name.length<=255&&name!=='.'&&name!=='..'&&!/[\\/\x00-\x1f\x7f]/.test(name);
function strictBytes(value,max,expected){
 if(typeof value!=='string'||!value||value.length>Math.ceil(max/3)*4)throw Error('Invalid backup encoding.');
 const raw=bytes(value);
 if(raw.length>max||(expected!==undefined&&raw.length!==expected)||b64(raw)!==value)throw Error('Invalid backup encoding.');
 return raw;
}
const aad=(header,part,...fields)=>json([format,1,header.vaultId,header.backupId,header.folderId,part,...fields]);

async function key(raw,usage){
 if(!(raw instanceof Uint8Array)||raw.length!==32)throw Error('Invalid backup key length.');
 return crypto.subtle.importKey('raw',raw,'AES-GCM',false,[usage]);
}
async function seal(raw,plain,aad){
 const iv=random(12);
 const cipher=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad},await key(raw,'encrypt'),plain));
 return {iv:b64(iv),cipher};
}
async function open(raw,iv,cipher,aad){
 try{return new Uint8Array(await crypto.subtle.decrypt({
  name:'AES-GCM',iv:strictBytes(iv,12,12),additionalData:aad
 },await key(raw,'decrypt'),cipher));}
 catch{throw Error('Backup decryption or authentication failed.');}
}
async function sealBox(raw,plain,context){
 const {iv,cipher}=await seal(raw,plain,context);
 return {iv,cipher:b64(cipher)};
}
function openBox(raw,box,context,max){
 return open(raw,box.iv,strictBytes(box.cipher,max),context);
}

function methodKind(method){
 const binding=method?.binding;
 if(!uuid.test(method?.id)||!binding)throw Error('Invalid backup recovery method.');
 if(method.type==='prf'){
  if(typeof binding.rpId!=='string'||!binding.rpId||binding.rpId.length>255||
     (binding.serial!==undefined&&!/^[1-9][0-9]{0,9}$/.test(binding.serial)))throw Error('Invalid enrolled FIDO binding.');
  strictBytes(binding.credentialId,1024);strictBytes(binding.salt,32,32);
  return 'prf';
 }
 if(method.type!=='piv'||!/^[1-9][0-9]{0,9}$/.test(binding.serial))throw Error('Invalid PIV backup binding.');
 if(binding.kind==='hybrid'&&fingerprint.test(binding.recipientKey))return 'hybrid';
 if(binding.kind==='mlkem1024-p384-v1'){
  strictBytes(binding.kemPublic,1568,1568);strictBytes(binding.ecPublic,160);
  return binding.kind;
 }
 throw Error('Only FIDO PRF and hybrid PIV recovery are supported.');
}

export function eligibleBackupMethods(record,legacyRp){
 return record.wrappers.filter(method=>method.type==='prf'||['hybrid','mlkem1024-p384-v1'].includes(method.binding.kind)).map(method=>{
  const binding=structuredClone(method.binding);
  if(method.type==='prf')binding.rpId ||= legacyRp;
  const eligible={id:method.id,type:method.type,binding};
  methodKind(eligible);
  return eligible;
 });
}

export async function sealRecoveryKey(header,method,material,batchKey){
 const kind=methodKind(method);
 if(!(material instanceof Uint8Array)||material.length!==32)throw Error('Invalid recovery secret.');
 if(kind==='hybrid')throw Error('Use the authenticated OpenPGP hybrid wrapper.');
 // The transient PRF / hybrid combiner output is never persisted. HKDF binds
 // the wrapping key to the signed recovery method and this specific backup.
 const input=await crypto.subtle.importKey('raw',material,'HKDF',false,['deriveBits']);
 const {id,type,binding}=method;
 const info=await crypto.subtle.digest('SHA-384',encode.encode(canonical({id,type,binding})));
 const wrapping=new Uint8Array(await crypto.subtle.deriveBits({
  name:'HKDF',hash:'SHA-384',salt:aad(header,'recovery',method.id),info
 },input,256));
 try{
  const context=aad(header,'recovery key',method.id);
  return batchKey?await sealBox(wrapping,batchKey,context):await openBox(wrapping,method.box,context,48);
 }finally{wrapping.fill(0);}
}

// The signed headers are bounded and checked before any private operation.
export function checkIndex(value,folderId){
 const {header,index,signature}=value||{};
 if(header?.format!==format||header.version!==1||!uuid.test(header.vaultId)||
    !uuid.test(header.backupId)||!driveId(header.folderId)||header.folderId!==folderId||
    typeof header.created!=='string'||!Number.isFinite(Date.parse(header.created))||
    !fingerprint.test(header.signer)||!Array.isArray(header.methods)||!header.methods.length||header.methods.length>16||
    new Set(header.methods.map(method=>method?.id)).size!==header.methods.length||
    header.localKey?.id!==header.backupId||header.localKey?.vaultId!==header.vaultId||
    !index||typeof index.cipher!=='string'||index.cipher.length>maxIndexBytes||
    typeof signature!=='string'||signature.length>88000)throw Error('Invalid encrypted Local files index.');
 strictBytes(index.iv,12,12);strictBytes(index.cipher,maxIndexBytes);
 strictBytes(signature,65536);
 for(const method of header.methods){
  const kind=methodKind(method);
  if(kind==='hybrid'){
   strictBytes(method.binding.cipher,262144);
  }else{
   strictBytes(method.box?.iv,12,12);strictBytes(method.box?.cipher,48,48);
   if(kind==='mlkem1024-p384-v1'){
    strictBytes(method.binding.kemCiphertext,1568,1568);
    strictBytes(method.binding.ecEphemeral,160);
   }
  }
 }
 return value;
}

export async function signaturePayload(header,index){
 // OpenPGP signs a purpose-separated digest of the canonical encrypted index,
 // including all recovery bindings, the source vault and the Drive folder.
 const digest=await sha(encode.encode(canonical({header,index})));
 return b64(encode.encode('Sequoia IWA Local files backup v1\n'+digest));
}

function checkEntries(entries){
 if(!Array.isArray(entries)||!entries.length||entries.length>maxFiles)throw Error('Invalid backup file list.');
 const fileIds=new Set(),driveIds=new Set();
 for(const entry of entries){
  if(!entry||!uuid.test(entry.id)||!nameValid(entry.name)||!driveId(entry.driveId)||
     !hex256.test(entry.sha256)||!Number.isSafeInteger(entry.size)||entry.size<0||entry.size>maxBytes||
     fileIds.has(entry.id)||driveIds.has(entry.driveId)||!entry.keyBox)
   throw Error('Invalid backup file entry.');
  fileIds.add(entry.id);driveIds.add(entry.driveId);
 }
 return entries;
}

export async function createFileBackup({store,drive,recovery,signer,hybridPivOnly=false,signal,review,progress=()=>{}}){
 const guard=()=>signal?.throwIfAborted();
 const files=await store.list(signal);
 guard();
 if(!files.length)throw Error('Add a Local file before backing up.');
 if(files.some(file=>file.unreadable))throw Error('Some Local files failed authentication. Resolve them before backing up.');
 if(!fingerprint.test(signer.fingerprint))throw Error('Select your OpenPGP v6 signing identity.');
 const plan=await recovery.plan(signal);
 // Choose wrappers for this backup without changing the vault's enrollment.
 const methods=hybridPivOnly?plan.methods.filter(method=>method.type==='piv'):plan.methods;
 if(!methods.length)throw Error(hybridPivOnly?'Enroll a hybrid PIV recovery method first.':'Enroll a FIDO PRF or hybrid PIV recovery method first.');
 if(review&&!review(methods,files.length))throw Error('Backup cancelled.');
 guard();
 const backupId=crypto.randomUUID(),batchKey=random(32);
 let folderId;
 try{
  // Wrap first, before writing any file data. Included PRF methods require
  // the exact enrolled credentials, while hybrid PIV uses verified public material.
  const header={format,version:1,backupId,vaultId:plan.vaultId,created:new Date().toISOString(),signer:signer.fingerprint,
   folderId:null,methods:[],localKey:null};
  // Per-method AAD uses the unique backup UUID, not the eventual Drive folder.
  // The signed index subsequently binds the entire envelope to that folder.
  const context={...header,folderId:null};
  for(const method of methods){
   progress('Preparing '+(method.type==='prf'?'FIDO PRF':'hybrid PIV')+' recovery'+(method.binding.serial?' · SN# '+method.binding.serial:'')+'…');
   header.methods.push(await recovery.wrap(context,method,batchKey,signal));
   guard();
  }
  header.localKey=await store.wrapBackupKey(backupId,batchKey,signal);
  await recovery.check(plan,signal);
  folderId=header.folderId=await drive.createFileBackupFolder(backupId,signal);
  const entries=[];
  for(const [i,file] of files.entries()){
   progress('Encrypting and uploading file '+(i+1)+' of '+files.length+'…');
   await recovery.check(plan,signal);
   const {plain,name}=await store.open(file.id,signal);
   const id=crypto.randomUUID(),cek=random(32);
   try{
    guard();
    const size=plain.length;
    const {iv,cipher}=await seal(cek,plain,aad(header,'file',id,size));
    plain.fill(0);
    const keyBox=await sealBox(batchKey,cek,aad(header,'file key',id,size));
    const sha256=await sha(cipher);
    guard();
    const remoteId=await drive.uploadFileBackup(folderId,backupId,id,cipher,signal);
    entries.push({id,name,size,driveId:remoteId,sha256,iv,keyBox});
   }finally{cek.fill(0);plain.fill(0);}
  }
  checkEntries(entries);
  await recovery.check(plan,signal);
  progress('Signing the encrypted backup index…');
  const indexPlain=json({files:entries});
  let index;
  try{index=await sealBox(batchKey,indexPlain,aad(header,'index'));}finally{indexPlain.fill(0);}
  const payload=await signaturePayload(header,index);
  const signature=await signer.sign(payload,signal);
  await signer.verify({payload,signature,expected:header.signer});
  await recovery.check(plan,signal);
  const sealed=checkIndex({header,index,signature},folderId);
  await drive.uploadFileBackupIndex(folderId,backupId,json(sealed),signal);
  return entries.length;
 }catch(error){
  if(folderId)throw Error(error.message+' Check Drive for the index before restarting. Folders without an index are incomplete.');
  throw error;
 }finally{batchKey.fill(0);}
}

export async function verifyFileBackup(index,folderId,signer){
 const {header,index:box,signature}=structuredClone(checkIndex(index,folderId));
 if(header.signer!==signer.fingerprint)throw Error('Backup signer does not match the trusted fingerprint.');
 await signer.verify({payload:await signaturePayload(header,box),signature,expected:header.signer});
 const review={header:structuredClone(header)};
 verifiedIndexes.set(review,{header,index:box});
 return review;
}

export async function unlockFileBackup(verified,methodId,{store,recovery,signal}){
 const approved=verifiedIndexes.get(verified);
 if(!approved)throw Error('Verify the signed backup index first.');
 const {header,index}=approved;
 let batchKey,plain;
 try{
  if(methodId==='local'){
   batchKey=await store.unwrapBackupKey(header.backupId,header.localKey,signal);
  }else{
   const method=header.methods.find(entry=>entry.id===methodId);
   if(!method)throw Error('Select a recovery method from this backup.');
   batchKey=await recovery.open({...header,folderId:null},method,signal);
  }
  signal?.throwIfAborted();
  plain=await openBox(batchKey,index,aad(header,'index'),maxIndexBytes);
  const files=checkEntries(JSON.parse(decode.decode(plain)).files);
  signal?.throwIfAborted();
  let closed=false;
  return {
   files:files.map(({id,name,size})=>({id,name,size})),
   close(){closed=true;batchKey.fill(0);},
   async restore(id,{drive,signal}){
    const live=()=>{signal?.throwIfAborted();if(closed)throw Error('Unlock the backup again.');};
    live();
    const file=files.find(entry=>entry.id===id);
    if(!file)throw Error('Select a file from the verified index.');
    const cipher=await drive.downloadFileBackup(header.folderId,header.backupId,file.driveId,file.size+16,signal);
    if(cipher.length!==file.size+16||await sha(cipher)!==file.sha256)throw Error('Encrypted file does not match the signed index.');
    live();
    const cek=await openBox(batchKey,file.keyBox,aad(header,'file key',id,file.size),48);
    let content;
    try{
     content=await open(cek,file.iv,cipher,aad(header,'file',id,file.size));
     live();
     // The destination store encrypts again with its own vault's file key.
     await store.add(new File([content],file.name),signal);
    }finally{cek.fill(0);content?.fill(0);}
   },
  };
 }catch(error){batchKey?.fill(0);throw error;}
 finally{plain?.fill(0);}
}
