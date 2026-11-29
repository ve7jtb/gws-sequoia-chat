import {b64,bytes} from '../vault/core.js';
import {createFileBackup,verifyFileBackup,unlockFileBackup} from './drive-backup.js';

let verifier;
async function verifySignature(certificate,{payload,signature,expected}){
 verifier ||= import('../wasm/sequoia_iwa_verify.js').then(async module=>{await module.default();return module.verify_detached;});
 const verify=await verifier;
 const {signatures}=JSON.parse(verify(JSON.stringify({certificates:[certificate],payload,signature})));
 if(signatures.length!==1||signatures[0].status!=='valid'||
    signatures[0].fingerprint!==expected||signatures[0].pqSigning!==true)
  throw Error('Expected one valid hybrid signature from the selected backup signer.');
}

export function initializeFileBackup({window,document,transport,connect,identities,selectSigner,refreshFiles}){
 const $=id=>document.getElementById('local-backup-'+id);
 let operation=null,verified=null,opened=null,pageToken='';
 const controls=['connect','create','export-signer','list','more','review','unlock','restore','signer','piv-only','index','methods','files','source-cert','source-fingerprint'];
 const say=message=>{$('status').textContent=message;};
 function forget(){
  opened?.close();opened=null;verified=null;
  $('methods').replaceChildren();$('files').replaceChildren();
  $('unlock').disabled=true;$('restore').disabled=true;
  $('directory').hidden=true;
 }
 function clear(){
  operation?.abort();forget();pageToken='';
  $('index').replaceChildren();$('source-cert').value='';$('source-fingerprint').value='';
  $('signer').replaceChildren();
  $('piv-only').checked=false;
  $('auth').hidden=true;say('');
 }
 async function run(job){
  if(operation||!window.vaultIsUnlocked?.())return;
  const controller=new AbortController();operation=controller;
  const {signal}=controller;
  for(const name of controls)$(name).disabled=true;
  say('Working…');
  try{await job(signal);}
  catch(error){if(!signal.aborted)say(error.message);}
  finally{
   operation=null;
   for(const name of controls)$(name).disabled=false;
   $('more').disabled=!pageToken;
   $('unlock').disabled=!verified;
   $('restore').disabled=!opened;
  }
 }
 function option(select,value,label){
  const o=document.createElement('option');o.value=value;o.textContent=label;select.append(o);
 }
 function refreshIdentities(){
  if(!window.vaultIsUnlocked?.())return;
  const previous=$('signer').value;
  $('signer').replaceChildren();
  option($('signer'),'','Choose your OpenPGP v6 identity');
  for(const identity of identities())option($('signer'),identity.id,identity.label);
  if([...$('signer').options].some(row=>row.value===previous))$('signer').value=previous;
 }
 async function list(more,signal){
  const result=await (await transport()).listFileBackups(more?pageToken:'',signal);
  signal.throwIfAborted();
  if(!more){forget();$('index').replaceChildren();}
  for(const entry of result.files||[])option($('index'),entry.id,entry.modifiedTime||entry.id);
  pageToken=result.nextPageToken||'';
  say($('index').options.length?'Choose a backup to verify.':'No complete Local files backups found.');
 }
 $('connect').onclick=()=>run(async signal=>{
  await connect($('auth'),signal);
  signal.throwIfAborted();await list(false,signal);
 });
 $('list').onclick=()=>run(signal=>list(false,signal));
 $('more').onclick=()=>run(signal=>list(true,signal));
 $('create').onclick=()=>{
  const selected=$('signer').value;
  const hybridPivOnly=$('piv-only').checked;
  if(!selected){say('Select a signing identity first.');return;}
  run(async signal=>{
   const signer=await selectSigner(selected);
   signal.throwIfAborted();
   const total=await createFileBackup({
    store:window.localFiles,drive:await transport(),recovery:window.localFileBackupRecovery,hybridPivOnly,signal,progress:say,
    review:(methods,count)=>window.confirm('Back up '+count+' encrypted file(s) with these recovery methods?\n'+
     methods.map(method=>(method.type==='prf'?'FIDO PRF (PIN and touch)':'Hybrid PIV')+
      (method.binding.serial?' · SN# '+method.binding.serial:'')+
      (method.type==='prf'?' · credential '+method.binding.credentialId.replace(/=+$/,'').slice(-12):'')).join('\n')),
    signer:{fingerprint:signer.fingerprint,sign:signer.sign,verify:request=>verifySignature(signer.certificate,request)},
   });
   signal.throwIfAborted();
   $('piv-only').checked=false;
   await list(false,signal);
   if(!signal.aborted)say('Backup complete. Signed index and '+total+' encrypted file(s) uploaded.');
  });
 };
 $('export-signer').onclick=()=>run(async signal=>{
  const selected=await selectSigner($('signer').value);
  signal.throwIfAborted();
  const url=URL.createObjectURL(new Blob([bytes(selected.certificate)],{type:'application/pgp-keys'}));
  const link=document.createElement('a');
  link.href=url;link.download='local-files-backup-signer-'+selected.fingerprint+'.pgp';link.click();
  window.setTimeout(()=>URL.revokeObjectURL(url),30000);
  say('Public signing certificate exported. Keep its full fingerprint: '+selected.fingerprint);
 });
 $('index').addEventListener('change',forget);
 $('review').onclick=()=>run(async signal=>{
  forget();
  const file=$('source-cert').files[0],id=$('index').value;
  if(!id)throw Error('Choose a backup first.');
  let certificate,fingerprint;
  if(file){
   fingerprint=$('source-fingerprint').value.trim().replaceAll(/\s/g,'').toUpperCase();
   if(!/^[A-F0-9]{64}$/.test(fingerprint)||file.size<1||file.size>200000)
    throw Error('Use the source public certificate and its independently verified full v6 fingerprint.');
   certificate=b64(await file.arrayBuffer());
  }else{
   const signer=await selectSigner($('signer').value);
   ({fingerprint,certificate}=signer);
  }
  const {value,folderId}=await (await transport()).downloadFileBackupIndex(id,signal);
  const openedIndex=await verifyFileBackup(value,folderId,{fingerprint,verify:request=>verifySignature(certificate,request)});
  signal.throwIfAborted();
  verified=openedIndex;
  const recovery=window.localFileBackupRecovery;
  option($('methods'),'','Choose the exact source recovery method');
  if(verified.header.vaultId===recovery.currentVaultId())option($('methods'),'local','Current vault · ML-KEM-1024 + X448');
  for(const method of verified.header.methods){
   const {binding}=method;
   const label=method.type==='prf'?'FIDO PRF · credential '+binding.credentialId.slice(-12).replace(/=+$/,''):
    binding.kind==='hybrid'?'Hybrid PIV · ML-KEM-768 + X25519':'Hybrid PIV · ML-KEM-1024 + P-384';
   option($('methods'),method.id,label+(binding.serial?' · SN# '+binding.serial:''));
  }
  say('Signature verified. Select a source recovery method to reveal filenames.');
 });
 $('unlock').onclick=()=>run(async signal=>{
  if(!verified||!$('methods').value)throw Error('Select a verified backup and recovery method.');
  opened?.close();opened=null;$('files').replaceChildren();$('directory').hidden=true;
  const result=await unlockFileBackup(verified,$('methods').value,{
   store:window.localFiles,recovery:window.localFileBackupRecovery,signal,
  });
  if(signal.aborted){result.close();return;}
  opened=result;
  for(const file of [...result.files].sort((a,b)=>a.name.localeCompare(b.name))){
   option($('files'),file.id,file.name+' · '+file.size.toLocaleString()+' bytes');
  }
  $('directory').hidden=false;say('Select the files to restore. Files with the same name are kept as separate copies.');
 });
 $('restore').onclick=()=>run(async signal=>{
  const selected=[...$('files').selectedOptions];
  if(!opened||!selected.length)throw Error('Select one or more files.');
  const drive=await transport();
  let restored=0;
  try{
   for(const file of selected){
    say('Restoring file '+(restored+1)+' of '+selected.length+'…');
    await opened.restore(file.value,{drive,signal});
    restored++;
   }
  }catch(error){throw Error(restored+' file(s) restored before stopping. '+error.message);}
  finally{if(restored&&!signal.aborted)refreshFiles();}
  if(!signal.aborted)say('Restored and encrypted '+restored+' file(s) in this vault.');
 });
 $('close').onclick=()=>{operation?.abort();forget();say('Backup closed.');};
 window.addEventListener('iwa-vault-locked',clear);
 window.addEventListener('pagehide',clear);
 // The account-scoped inventory is refreshed asynchronously after unlock.
 window.addEventListener('iwa-signing-identities-updated',refreshIdentities);
 document.getElementById('local-files-tab').addEventListener('click',refreshIdentities);
 refreshIdentities();
}
