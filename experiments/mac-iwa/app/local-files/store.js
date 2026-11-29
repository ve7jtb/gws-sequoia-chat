import {b64,bytes} from '../vault/core.js';
import {localFileCrypto} from './client.js';
import {createLocalFileStorage,maxBytes} from './storage.js';

const kind='Local file encryption key';
const slot=state=>state.items.filter(item=>item.kind===kind);
const draftName=(id,revision)=>'Local file draft '+id+' '+b64(revision).replaceAll('/','_');
function requireRevision(revision){
 if(!(revision instanceof Uint8Array)||revision.length!==12)throw Error('Missing local file revision.');
}

export function createLocalFileStore(access,{storage=createLocalFileStorage(),operate=localFileCrypto}={}){
 async function context(signal){
  const state=access.snapshot();
  if(!state.unlocked)throw Error('Unlock the vault first.');
  const check=async()=>{
   signal?.throwIfAborted();
   await access.assertCurrent(state);
   signal?.throwIfAborted();
  };
  await check();
  const found=slot(state);
  if(found.length>1)throw Error('More than one local file key is recorded in this vault.');
  const key=found[0];
  if(key&&(key.version!==1||typeof key.publicKey!=='string'||typeof key.seed!=='string'))throw Error('Invalid local file key.');
  return {state,key,check,vaultId:state.vaultId};
 }
 async function openFile(id,signal,withDraft=false){
  const {vaultId,key,check}=await context(signal);
  if(!key)throw Error('Restore the vault containing this local file store key.');
  const stored=await storage.read(vaultId,id,signal);
  if(!stored||stored.id!==id)throw Error('Local file is unavailable.');
  const {draft,...row}=stored;
  async function decrypt(envelope){
   if(!(envelope?.fileBox instanceof Blob)||envelope.fileBox.size>maxBytes+16)throw Error('Invalid encrypted file size.');
   const fileBox=new Uint8Array(await envelope.fileBox.arrayBuffer());
   await check();
   return operate('open',{vaultId,keyId:key.id,publicKey:key.publicKey,seed:key.seed,row:{...envelope,fileBox}},{signal});
  }
  const result=await decrypt(row);
  let recovered;
  try{
   if(withDraft&&draft){
    recovered=await decrypt(draft);
    // The encrypted name binds the draft to the exact saved file revision.
    if(recovered.name!==draftName(id,row.nameIv))throw Error('The encrypted draft does not match this file.');
   }
   await check();
   return {...result,revision:row.nameIv,...(withDraft?{draft:recovered?.plain??null,draftId:draft?.id??null}:{})};
  }catch(error){result.plain.fill(0);recovered?.plain.fill(0);throw error;}
 }
 return Object.freeze({
  async list(signal){
   const {vaultId,key,check}=await context(signal);
   const records=await storage.list(vaultId,signal);
   await check();
   if(!records.length)return [];
   if(!key)throw Error('Restore the vault containing this local file store key.');
   const rows=records.map(({fileBox,draft,...header})=>header);
   const result=await operate('list',{vaultId,keyId:key.id,publicKey:key.publicKey,seed:key.seed,rows},{signal});
   await check();
   return result;
  },
  async add(file,signal){
   if(!file||!Number.isSafeInteger(file.size)||file.size<0||file.size>maxBytes)throw Error('Choose a file up to 16 MiB.');
   let current=await context(signal);
   const {vaultId}=current;
   if(!current.key){
    // Commit the recovery key first. A cancelled or failed write may leave
    // an unused key, but cannot leave ciphertext whose key was never saved.
    if((await storage.list(vaultId,signal)).length)throw Error('Restore the existing local file store key first.');
    const id=crypto.randomUUID();
    const pair=await operate('generate',{vaultId,keyId:id},{signal});
    const item={kind,id,name:'Local files · ML-KEM-1024 + X448',version:1,...pair};
    await current.check();
    await access.replaceItems([...current.state.items,item],current.state,{signal,change:'local-file-key'});
    current=await context(signal);
    if(current.vaultId!==vaultId||current.key?.id!==id)throw Error('The file encryption key changed.');
   }
   const {key,check}=current;
   const plain=new Uint8Array(await file.arrayBuffer());
   try{
    await check();
    const sealed=await operate('seal',{vaultId,keyId:key.id,publicKey:key.publicKey,id:crypto.randomUUID(),name:file.name,plain},{signal});
    await check();
    // A Blob keeps the encrypted contents lazy when reading the file list.
    await storage.add({...sealed,fileBox:new Blob([sealed.fileBox])},signal);
    await check();
    return sealed.id;
   }finally{
    // The browser worker may already own the transferred buffer.
    if(plain.byteLength)plain.fill(0);
   }
  },
  open:openFile,
  openEditor:(id,signal)=>openFile(id,signal,true),
  async saveDraft(id,plain,revision,draftId,signal){
   try{
    requireRevision(revision);
    if(plain!==null&&(!(plain instanceof Uint8Array)||plain.length>maxBytes))throw Error('Choose a file up to 16 MiB.');
    const {vaultId,key,check}=await context(signal);
    if(!key)throw Error('Restore the vault containing this local file store key.');
    let draft=null;
    if(plain!==null){
     const sealed=await operate('seal',{vaultId,keyId:key.id,publicKey:key.publicKey,id:crypto.randomUUID(),
      name:draftName(id,revision),plain},{signal});
     draft={...sealed,fileBox:new Blob([sealed.fileBox])};
    }
    await check();
    await storage.writeDraft(vaultId,id,key.id,draft,revision,draftId,signal);
    await check();
    return draft?.id??null;
   }finally{if(plain instanceof Uint8Array&&plain.byteLength)plain.fill(0);}
  },
  async replace(id,name,plain,revision,signal,draftId=null){
   try{
    if(!(plain instanceof Uint8Array)||plain.length>maxBytes)throw Error('Choose a file up to 16 MiB.');
    requireRevision(revision);
    const {vaultId,key,check}=await context(signal);
    if(!key)throw Error('Restore the vault containing this local file store key.');
    const sealed=await operate('seal',{vaultId,keyId:key.id,publicKey:key.publicKey,id,name,plain},{signal});
    await check();
    await storage.replace({...sealed,fileBox:new Blob([sealed.fileBox])},revision,signal,draftId);
    await check();
    return sealed.nameIv;
   }finally{
    if(plain instanceof Uint8Array&&plain.byteLength)plain.fill(0);
   }
  },
  async wrapBackupKey(backupId,secret,signal){
   const {vaultId,key,check}=await context(signal);
   if(!key||secret.length!==32)throw Error('An existing Local files key is required.');
   // Reuse the authenticated hybrid envelope with the backup UUID as its ID.
   const plain=secret.slice();
   try{
    const row=await operate('seal',{vaultId,keyId:key.id,publicKey:key.publicKey,id:backupId,name:'Drive backup key',plain},{signal});
    await check();
    return Object.fromEntries(Object.entries(row).map(([name,value])=>[name,value instanceof Uint8Array?b64(value):value]));
   }finally{if(plain.byteLength)plain.fill(0);}
  },
  async unwrapBackupKey(backupId,box,signal){
   const {vaultId,key,check}=await context(signal);
   if(!key||box.vaultId!==vaultId||box.keyId!==key.id||box.id!==backupId||box.size!==32)
    throw Error('Select an authenticator from the source backup.');
   const row={...box};
   for(const name of ['capsule','nameIv','fileIv','nameBox','fileBox'])row[name]=bytes(box[name]);
   const result=await operate('open',{vaultId,keyId:key.id,publicKey:key.publicKey,seed:key.seed,row},{signal});
   try{
    await check();
    if(result.name!=='Drive backup key'||result.plain.length!==32)throw Error('Invalid Local files backup key.');
    return result.plain;
   }catch(error){result.plain.fill(0);throw error;}
  },
  async remove(id,signal){
   const {vaultId,check}=await context(signal);
   await storage.remove(vaultId,id,signal);
   await check();
  },
 });
}
