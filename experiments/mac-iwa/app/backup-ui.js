// Load the same required-SCP policy before any backup PRF assertion.
import './secure-channel-ui.js';
import {Vault,load} from './vault/core.js';
import {evaluate,extensionRp} from './ctap2-smartcard.js';
import {capture,unseal,digest,restore,browserStorage,recoveryVault,PENDING} from './complete-backup.js';
import {createBackupDrive,DRIVE_SCOPE} from './backup-drive.js';
import {runLoopbackPkceOAuth,getLoopbackClientId,getLoopbackClientSecret} from './google-loopback-oauth.js';
import {backupVaultSession} from './vault/backup-session.js';
import {backupUnlockChoices,unlockBackup} from './vault/backup-unlock.js';
import {detailedUnlockMethodLabel} from './vault/labels.js';
import {prepareLevel3VaultUnlock} from './vault/hardware.js';
import {showVaultUnlockProgress} from './vault/unlock-progress.js';
import {createVaultPresenceMonitor,monitoredVaultSerial} from './vault/presence.js';
import {decryptWithHardware} from './decryption-session.js';
const workerPath='/decryption-worker.js';
const workerPolicy=globalThis.trustedTypes?.createPolicy('sequoia-backup-decryption-worker',{
 createScriptURL:url=>{if(url!==workerPath)throw Error('Unexpected backup worker');return url;}
});
const el=id=>document.getElementById('backup-'+id),storage=browserStorage(),restoreDrive=createBackupDrive();
let drive=restoreDrive;
const screen=el('screen'),application=document.getElementById('application-screen');
let verificationVault=new Vault(),source,restoreOnly=true,restoreSource=null;
const security=['secure-yubikey-connection','secure-yubikey-beta','secure-yubikey-status'].map((id,index)=>{
 const node=document.getElementById(id),control=index<2?node.closest('label'):node;
 const home=document.createComment('security control home');control.before(home);
 return {control,home};
});
function show(){
 application.hidden=true;screen.hidden=false;
 for(const {control} of security)el('security-controls').append(control);
}
function hide(){
 for(const {control,home} of security)home.after(control);
 screen.hidden=true;application.hidden=false;
}
window.openEncryptedBackup=async()=>{
 restoreOnly=true;restoreSource=null;source=null;clearBackup();
 show();
 history.replaceState(null,'','/#backup');
 source=await load();
 const pending=!!localStorage.getItem(PENDING);
 // Keep a first-run or recovery visit focused on restoring through completion.
 restoreOnly=!source||pending;
 drive=restoreOnly?restoreDrive:window.googleTransport.backupDrive;
 methods(source,'source-methods');updateSourceActions();
 if(pending)tell('Finish the interrupted restore with the same encrypted backup.');
 else tell(!restoreOnly&&backupVaultSession?.unlocked()?'Using your unlocked vault for backup.':'');
};
document.getElementById('backup-link').onclick=event=>{event.preventDefault();window.openEncryptedBackup().catch(error=>tell(error.message));};

let box=null,review=null,busy=false,page='',controller,timer,unlockAbort;
const tell=s=>el('status').textContent=s;
const tellLocal=s=>el('create-status').textContent=s;
const tellDrive=s=>el('drive-status').textContent=s;
const tellVerify=s=>el('verify-status').textContent=s;
const filename='sequoia-complete.encrypted.json';
const verificationPresence=createVaultPresenceMonitor({
 probe:serial=>window.SequoiaSmartCardPiv.verifyVaultKeyPresence(serial),
 onTimeout:serial=>{
  clear();
  tellVerify('Backup verification locked. Could not verify unlock key SN# '+serial+' over SCP11b for 30 seconds.');
 },
});
window.addEventListener('focus',verificationPresence.refresh);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)void verificationPresence.refresh();});
document.addEventListener('freeze',()=>{if(verificationPresence.serial)clearBackup();});
function clear(){verificationPresence.stop();el('restore-success').hidden=true;el('restore').textContent='Restore into empty instance';box=null;review=null;verificationVault.lock();el('restore').disabled=true;el('save').disabled=true;tellLocal('');tellVerify('');el('review').textContent='';el('approve').checked=false;methods(null);}
function disconnect(){
 controller?.abort();controller=null;restoreDrive.disconnect();el('auth').hidden=true;
 page='';el('files').replaceChildren();el('more').hidden=true;
 updateSourceActions();
}
function touch(){if(screen.hidden)return;clearTimeout(timer);timer=setTimeout(()=>{clearBackup();tell('Backup session cleared after inactivity.');},300000);}
async function run(fn,onError=tell,progress){
 if(busy)return;
 busy=true;updateSourceActions();touch();
 if(progress)el(progress).hidden=false;
 try{await fn();touch();}
 catch(error){onError(error.message);}
 finally{if(progress)el(progress).hidden=true;busy=false;updateSourceActions();}
}
function select(value){
 clear();
 const record=recoveryVault(value,location.origin);
 box=value;
 methods(record);
 el('save').disabled=restoreOnly||!!restoreSource;
 updateSourceActions();
}
function save(){const url=URL.createObjectURL(new Blob([JSON.stringify(box)],{type:'application/octet-stream'}));const a=document.createElement('a');a.href=url;a.download=filename;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
function methods(record,id='methods'){
 const list=el(id),{methods,selected}=backupUnlockChoices(record,list.value);
 list.replaceChildren(...methods.map(w=>{
  const option=document.createElement('option');
  option.value=w.id;
  option.textContent=detailedUnlockMethodLabel(w)+(w.id===record.default?' (default)':'');
  return option;
 }));
 list.value=selected||'';
 list.disabled=!methods.length;
 if(id==='methods')el('verify').disabled=busy||!methods.length;
}
function updateSourceActions(){
 const pending=!!localStorage.getItem(PENDING),unlocked=!!backupVaultSession?.unlocked();
 const driveRestore=restoreSource==='drive',canManage=!restoreOnly&&!restoreSource;
 el('restore-sources').hidden=!!restoreSource;
 el('change-source').hidden=!restoreSource;
 el('change-source').disabled=busy;
 el('restore-drive').disabled=el('restore-file').disabled=busy;
 el('drive-options').hidden=!canManage&&!driveRestore;
 el('drive-restore-options').hidden=!driveRestore;
 el('file-options').hidden=restoreSource!=='file';
 el('verify-options').hidden=!restoreSource;
 el('file').disabled=busy;
 el('title').textContent=!canManage?'Restore from encrypted backup':'Complete encrypted backup';
 el('restore-intro').hidden=!restoreOnly||!!restoreSource;
 el('create-options').hidden=!canManage;
 el('upload-options').hidden=!canManage;
 el('drive-help').textContent=driveRestore?'Sign in to the Google account where the backup is stored.':
  'Backups use the Google account connected to this workspace.';
 el('source-unlock').hidden=!canManage||pending||unlocked;
 const connected=drive.connected();
 const canCreate=canManage&&!busy&&!pending&&unlocked;
 el('export').disabled=!canCreate;
 el('back').disabled=pending||busy;
 el('connect').hidden=drive!==restoreDrive;
 el('connect').disabled=busy;
 el('connect').textContent=connected?'Reconnect Google Drive':'Connect Google Drive';
 el('upload').disabled=!canCreate||!connected;
 el('list').disabled=busy||!connected||!driveRestore;
 el('more').disabled=busy||!connected||!driveRestore;
 el('download').disabled=busy||!driveRestore||!connected||!el('files').value;
 el('verify').disabled=busy||!restoreSource||!box||!el('methods').value;
 el('drive-connection').textContent=!connected?(drive===restoreDrive?'Google Drive is disconnected. Connect it on this page.':'Sign in to Google from the workspace to use Drive.'):
  driveRestore?'Google Drive is connected. List backups to choose one to restore.':
  !unlocked?'Google Drive is connected. Unlock the source vault to create and upload a backup.':
  'Google Drive is connected. Encrypted backups go to My Drive in the account you signed in with.';
}

// Only reader-discovery failures show this reminder. Never automatically retry
// an assertion: other failures may occur after a PIN has reached the key.
function showMissingKey(wrapper){
 const dialog=el('insert-dialog');
 el('insert-details').textContent='No key found. Connect '+detailedUnlockMethodLabel(wrapper)+' to this computer, then select Unlock again. No PIN was submitted.';
 el('insert-close').onclick=()=>dialog.close();
 dialog.showModal();el('insert-close').focus();
}
async function unlock(record,vault,methodId,report=tell){
 verificationPresence.stop();
 vault.lock();
 const w=record?.wrappers.find(w=>w.id===methodId);
 if(!w)throw Error('Select an enrolled unlock method.');
 report('Checking '+detailedUnlockMethodLabel(w)+' — keep the key connected.');
 const abort=new AbortController(),dialog=el('pin-dialog');unlockAbort=abort;
 const guard=()=>abort.signal.throwIfAborted();
 const progress=w.type==='piv'&&w.binding.kind==='hybrid'
  ?showVaultUnlockProgress(el('vault-progress'),w.binding.serial):null;
 const vaultProgress=event=>{guard();progress?.update(event);};
 const request=(op,data,options={})=>{
  guard();
  // Allow only the read and unwrap operations needed before the app unlocks.
  if(!['chat-identity-devices','chat-vault-ecdh','chat-vault-level5-open',
   'chat-decryption-material','chat-decapsulate-components'].includes(op))throw Error('Unsupported backup unlock operation.');
  if(['chat-decryption-material','chat-decapsulate-components'].includes(op)&&data?.service!=='Vault')
   throw Error('Backup recovery requires a vault operation.');
  return window.hardwareTransport.dispatch(op,data,{signal:abort.signal,...options,vaultProgress},
   {
    say:report,assertVault:guard,
    prepareLevel3VaultUnlock:async(serial,recipientKey,progress)=>{
     const {inspectBundle,inspectIdentity}=await import('./identities/client.js');
     const identity=await prepareLevel3VaultUnlock({serial,recipientKey,piv:window.SequoiaSmartCardPiv,inspectBundle,inspectIdentity,progress});
     guard();
     return identity;
    },
   });
 };
 const promptPin=details=>new Promise((resolve,reject)=>{
  el('pin-details').textContent='Key '+details.serial+' · RP '+details.rpId+' · '+details.retries+' PIN tries remaining';el('pin').value='';el('pin-progress').textContent='';el('pin').hidden=false;el('pin-ok').hidden=false;
  const cancelled=()=>{cleanup();reject(Error('Cancelled; no automatic retry'));};
  const cancel=()=>abort.abort();
  const ok=()=>{const value=el('pin').value,length=new TextEncoder().encode(value).length;
   if(value.length<4||length>63){el('pin-progress').textContent='Enter a FIDO PIN of at least four characters and at most 63 UTF-8 bytes.';return;}
   cleanup();el('pin').hidden=true;el('pin-ok').hidden=true;el('pin-progress').textContent='Touch the key when it flashes. Keep it connected.';resolve(value);};
  const key=e=>{if(e.key==='Enter'&&!e.repeat&&!e.isComposing){e.preventDefault();ok();}};
  const cleanup=()=>{el('pin').value='';el('pin-ok').onclick=null;el('pin').removeEventListener('keydown',key);abort.signal.removeEventListener('abort',cancelled);};
  abort.signal.addEventListener('abort',cancelled,{once:true});
  el('pin-ok').onclick=ok;el('pin').addEventListener('keydown',key);el('pin-cancel').onclick=cancel;dialog.oncancel=e=>{e.preventDefault();cancel();};dialog.showModal();el('pin').focus();
 });
 try{
  const authenticated=await unlockBackup(record,w.id,vault,{
   request,evaluate,promptPin,
   decrypt:options=>decryptWithHardware({...options,signal:abort.signal,
    createWorker:()=>new Worker(workerPolicy?workerPolicy.createScriptURL(workerPath):workerPath,{type:'module'})}),
   legacyRp:extensionRp(),
   expectedSerial:localStorage.getItem('iwa-fido-expected-serial'),signal:abort.signal,
   progress:m=>el('pin-progress').textContent=m,
  });
  verificationPresence.start(monitoredVaultSerial(authenticated.serial));
  report('Authenticator unlocked the vault. Keep the unlock key connected.');
 }catch(e){
  if(/No PC\/SC smart card readers detected/i.test(e.message)){
   showMissingKey(w);throw Error('Connect the selected key and retry. No reader was detected; no PIN was submitted.');
  }
  throw e;
 }finally{progress?.close();unlockAbort=null;el('pin').value='';if(dialog.open)dialog.close();}
}
el('unlock').onclick=()=>run(async()=>{
 source=await load();methods(source,'source-methods');
 if(!backupVaultSession)throw Error('Finish restoring the backup before unlocking the app.');
 await unlock(source,verificationVault,el('source-methods').value);
 try{await backupVaultSession.adopt(verificationVault,{presence:verificationPresence.snapshot});}
 catch(error){verificationVault.lock();throw error;}
 finally{verificationPresence.stop();}
 verificationVault=new Vault();
 updateSourceActions();
 tell('Authenticator unlocked the vault. Keep the unlock key connected.');
});
async function createVerifiedBackup(){
 if(restoreOnly||restoreSource||!backupVaultSession?.unlocked()||localStorage.getItem(PENDING))throw Error('Unlock the source vault and finish any pending restore first.');
 clear();const snapshot=await capture(storage,location.origin);
 const candidate=await backupVaultSession.create(snapshot);
 if(await digest(snapshot)!==await digest(await capture(storage,location.origin))||!backupVaultSession.unlocked())
  throw Error('App data changed during export. Close other windows and retry.');
 select(candidate);
 return candidate;
}
el('export').onclick=()=>run(async()=>{
 await createVerifiedBackup();
 tellLocal('Backup verified. Select Download encrypted backup (.json) to save it.');
},tellLocal);
el('save').onclick=()=>{
 if(restoreOnly||restoreSource||!box)return;
 save();tellLocal('Download requested for '+filename+'. Check Chrome’s Downloads for the saved file or save prompt.');
};
el('file').onchange=()=>run(async()=>{clear();const f=el('file').files[0];if(!f||f.size>24*1024*1024)throw Error('Invalid backup file size');select(JSON.parse(await f.text()));tellVerify('Backup file loaded. Select an enrolled unlock method, then choose Unlock and verify selected backup.');},tellVerify);
el('verify').onclick=()=>run(async()=>{
 const selected=box,verified=verificationVault;
 review=null;el('review').textContent='';el('restore-success').hidden=true;el('restore').textContent='Restore into empty instance';
 el('restore').disabled=true;el('approve').checked=false;
 await unlock(recoveryVault(selected,location.origin),verified,el('methods').value,tellVerify);
 tellVerify('Checking backup integrity…');
 let snapshot,hash;
 try{
  snapshot=await unseal(selected,verified,location.origin);
  hash=await digest(snapshot);
  verificationPresence.check();
  if(box!==selected||!verified.unlocked)throw Error('Backup review expired. Verify the file again.');
 }catch(error){verificationPresence.stop();verified.lock();throw error;}
 review=snapshot;
 el('review').textContent=JSON.stringify({origin:review.origin,databases:review.databases.map(r=>({name:r.name,present:r.value!==null})),settings:review.settings.length,preservedLocalSettings:['SCP requirement','beta SD pin selection','hardware transport'],sha256:hash},null,2);
 el('restore').disabled=false;tellVerify('Backup verified. Review the details below and approve before restoring.');
},tellVerify,'verify-progress');
el('restore').onclick=()=>run(async()=>{if(!review||!el('approve').checked)throw Error('Review and explicitly approve trust restoration');el('restore').disabled=true;el('restore').textContent='Restoring and verifying…';
 const verified=verificationVault,entry=review;
 try{
  await restore(storage,entry,location.origin,{guard:()=>{
   verificationPresence.check();
   if(review!==entry||!verified.unlocked)throw Error('Backup review expired. Verify the file again.');
  }});
  await window.startIwaApplicationAfterRestore();
  await backupVaultSession.adopt(verified,{restored:true,presence:verificationPresence.snapshot});
  verificationPresence.stop();
  source=verified.record;methods(source,'source-methods');
  verificationVault=new Vault();
 }catch(e){el('restore').disabled=!review;el('restore').textContent='Restore into empty instance';updateSourceActions();throw e;}
 el('restore').textContent='Restore complete';el('restore-success').hidden=false;el('restore-success').focus();
 tell('Restore complete. Keep the unlock key connected to continue using the vault.');review=null;el('restore').disabled=true;updateSourceActions();});
const connectDrive=()=>run(async()=>{
 disconnect();
 const auth=new AbortController();controller=auth;
 const clientId=getLoopbackClientId();
 tellDrive('Complete Google sign-in to connect Drive for backups.');
 try{
  const session=await runLoopbackPkceOAuth({
   clientId,clientSecret:getLoopbackClientSecret(clientId),scopes:[DRIVE_SCOPE],signal:auth.signal,
   onAuthUrl:url=>{el('auth').href=url;el('auth').hidden=false;}
  });
  auth.signal.throwIfAborted();
  drive.connect(session);tellDrive('');
 }finally{if(controller===auth){controller=null;el('auth').hidden=true;}}
},tellDrive);
el('connect').onclick=connectDrive;
function chooseRestoreSource(next){
 if(busy)return;
 // Clear the staged archive, unlock and Drive session before switching sources.
 restoreSource=next;
 drive=next||restoreOnly?restoreDrive:window.googleTransport.backupDrive;
 clearBackup();
 if(next==='drive')return connectDrive();
 // Open from the button's click event so Chrome grants user activation.
 if(next==='file')el('file').click();
}
el('restore-drive').onclick=()=>chooseRestoreSource('drive');
el('restore-file').onclick=()=>chooseRestoreSource('file');
el('change-source').onclick=()=>chooseRestoreSource(null);
el('upload').onclick=()=>run(async()=>{
 drive.assertConnected();
 tellDrive('Creating and verifying an encrypted backup…');
 // The Drive action always captures current data. An older local export or
 // an archive staged for restore cannot become the upload by accident.
 const candidate=await createVerifiedBackup();
 tellLocal('A verified backup is ready to download as a local copy.');
 tellDrive('Uploading the verified encrypted backup to My Drive…');
 let result;
 try{result=await drive.upload(candidate);}
 catch(error){
  if(error instanceof TypeError)throw Error('Google Drive did not confirm the upload. Check My Drive before retrying.');
  throw error;
 }
 tellDrive('Uploaded to My Drive as '+result.name+'.');
},tellDrive);
async function list(more=false){
 const result=await drive.list(more?page:'');
 if(!more)el('files').replaceChildren();
 for(const f of result.files||[]){const o=document.createElement('option');o.value=f.id;o.textContent=f.name+' · '+f.modifiedTime;el('files').append(o);}
 page=result.nextPageToken||'';el('more').hidden=!page;
 tellDrive(el('files').options.length?'Select a Drive backup to load and verify.':'No complete encrypted backups found in this Drive account.');
}
el('files').onchange=updateSourceActions;
el('list').onclick=()=>run(()=>list(),tellDrive);el('more').onclick=()=>run(()=>list(true),tellDrive);
el('download').onclick=()=>run(async()=>{
 clear();tellDrive('Loading the selected encrypted backup from Google Drive…');
 select(await drive.download(el('files').value));
 tellDrive('Backup loaded for restore.');
 tellVerify('Select an enrolled unlock method, then choose Unlock and verify selected backup.');
},tellDrive,'drive-progress');
function clearBackup(){
 clearTimeout(timer);unlockAbort?.abort();disconnect();clear();tellDrive('');el('file').value='';
}
function returnToApp(){
 if(busy||localStorage.getItem(PENDING))return;
 clearBackup();hide();history.replaceState(null,'','/');
}
el('back').onclick=el('continue').onclick=returnToApp;
window.addEventListener('iwa-vault-locked',()=>{clearBackup();updateSourceActions();});
window.addEventListener('iwa-vault-unlocked',updateSourceActions);
window.addEventListener('pagehide',clearBackup);for(const e of ['pointerdown','keydown'])document.addEventListener(e,touch,{passive:true});
