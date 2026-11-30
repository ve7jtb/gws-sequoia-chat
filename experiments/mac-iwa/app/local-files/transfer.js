// Both panes use this boundary for picker, keyboard and drag-and-drop copies.
import {maxBytes} from './storage.js';
export function safeName(name){
 if(typeof name!=='string'||!name||name.length>255||/[\/\\\x00-\x1f\x7f]/.test(name)||['.','..'].includes(name))throw Error('Invalid file name.');
 return name;
}

// Bind every reviewed certificate and mailbox, independent of display sorting.
export function recipientBinding(rows){
 return JSON.stringify(rows.map(r=>[r.email,r.fingerprint,r.certificate]).sort((a,b)=>
  a[0].localeCompare(b[0])||a[1].localeCompare(b[1])||a[2].localeCompare(b[2])));
}

export function recipientsFor(signer,own,peers=[]){
 if(!signer)throw Error('Choose a signing identity.');
 // LibrePGP uses a different wire format. Report excluded identities in the
 // review and reject incompatible explicit recipients instead of dropping them.
 const compatible=row=>(row.version===5)===(signer.version===5);
 const eligible=own.filter(compatible);
 if(!eligible.length)throw Error('No eligible personal encryption key.');
 if(peers.some(row=>!compatible(row)))throw Error('A selected recipient requires a different OpenPGP format.');
 const unique=new Map();
 for(const row of [...eligible,...peers]){
  if(!row.certificate||!row.fingerprint||!row.email)throw Error('Incomplete public identity.');
  const key=row.recipientKey||row.fingerprint;
  if(!unique.has(key))unique.set(key,row);
 }
 if(unique.size>16)throw Error('The OpenPGP message supports at most 16 recipient keys.');
 return {rows:[...unique.values()],excluded:own.filter(row=>!compatible(row))};
}

export async function copyEntry({source,target,entry,choice,encrypt,verify,signal}){
 const name=safeName(entry.name);
 if(entry.directory||entry.unavailable||entry.size>maxBytes)throw Error('Choose a file up to 16 MiB.');
 signal.throwIfAborted();
 let plain,cipher;
 try{
  plain=await source.read(entry,signal);
  signal.throwIfAborted();
  if(!(plain instanceof Uint8Array)||plain.length>maxBytes)throw Error('File exceeds the transfer limit.');
  if(choice.mode==='verify'&&target.vault)return await verify(new File([plain],name));
  if(choice.mode==='original'){
   await target.write(name,plain,false,signal);
   signal.throwIfAborted();
   return name;
  }else{
   if(target.vault||!['self','others'].includes(choice.mode))throw Error('Invalid transfer protection.');
   cipher=await encrypt(name,plain,choice,signal);signal.throwIfAborted();
   const encryptedName=safeName(name+'.pgp');
   await target.write(encryptedName,cipher,true,signal);
   signal.throwIfAborted();
   return encryptedName;
  }
 }finally{
  // SFTP can transfer ownership of a buffer to its worker.
  if(plain?.byteLength)plain.fill(0);
  if(cipher?.byteLength)cipher.fill(0);
 }
}
