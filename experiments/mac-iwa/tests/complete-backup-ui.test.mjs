import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import {createBackupDrive, DRIVE_SCOPE} from '../app/backup-drive.js';

const source=readFileSync(new URL('../app/backup-ui.js',import.meta.url),'utf8');
function backupPage({hasVault=true,pending=false,beforeLoad=async()=>{},beforeVerify=async()=>{},beforeSignIn=async()=>{}}={}){
 const nodes=new Map(),events=new Map(),downloads=[],uploads=[],filePicks=[];
 let unlocked=hasVault&&!pending,captures=0,revision=1,uploadStatus=200;
 const node=id=>{
  if(!nodes.has(id))nodes.set(id,{value:'',options:[],hidden:true,disabled:true,textContent:'',
   closest(){return this;},before(){},after(){},close(){this.open=false;},append(o){this.options.push(o);this.value||=o.value;},
   replaceChildren(){this.options=[];this.value='';},
   click(){if(this.download)downloads.push(this.download);if(id==='backup-file')filePicks.push(id);},
  });
  return nodes.get(id);
 };
 const fetcher=async(url,options)=>{
  if(options.method==='POST'){
   uploads.push(options.body);
   return Response.json({id:'test-backup',name:'backup.encrypted.json'},{status:uploadStatus});
  }
  if(url.endsWith('?alt=media')){
   await beforeLoad();
   return Response.json({format:'sequoia-complete-backup',version:2,cipher:'existing-backup'});
  }
  assert.match(url,/\/drive\/v3\/files\?/);
  return Response.json({files:[{id:'test-backup',name:'backup.encrypted.json',modifiedTime:'2026-11-29'}]});
 };
 const drive=createBackupDrive({fetcher});
 const methods=[{id:'test-method',type:'prf',binding:{}}];
 const deps={
  Vault:class{lock(){this.unlocked=false;}},
  async unlockBackup(_record,_method,vault){vault.unlocked=true;return {serial:'fixture-only'};},
  async unseal(){
   await beforeVerify();
   return {origin:'isolated-app://test',databases:[],settings:[]};
  },
  monitoredVaultSerial:serial=>serial,
  load:async()=>hasVault?{}:null, evaluate(){}, extensionRp(){},
  capture:async()=>{captures++;return {revision};}, digest:async value=>JSON.stringify(value),
  browserStorage:()=>({}), recoveryVault:()=>({wrappers:methods}), PENDING:'pending',
  createBackupDrive:()=>drive, DRIVE_SCOPE,
  async runLoopbackPkceOAuth(){await beforeSignIn();return {scope:DRIVE_SCOPE,token:'fixture-token',expiresIn:3600};},
  getLoopbackClientId(){},getLoopbackClientSecret(){},
  backupVaultSession:{unlocked:()=>unlocked,async create(snapshot){
   return {format:'sequoia-complete-backup',version:2,cipher:'sealed-revision-'+snapshot.revision};
  }},
  backupUnlockChoices:record=>record?{methods,selected:'test-method'}:{methods:[],selected:null},
  detailedUnlockMethodLabel:()=> 'Test unlock method',
  createVaultPresenceMonitor:()=>({stop(){},start(){},check(){}}),
 };
 // The signed-in workspace and pre-login restore own separate Drive clients.
 const sharedDrive=createBackupDrive({fetcher});
 if(unlocked)sharedDrive.connect({scope:DRIVE_SCOPE,token:'workspace-token',expiresIn:3600});
 const window={googleTransport:{backupDrive:sharedDrive},addEventListener:(name,fn)=>events.set(name,fn)};
 vm.runInNewContext(source.replace(/^import .*;$/gm,''),{...deps,window,
  document:{getElementById:node,createElement:node,createComment(){},addEventListener(){}},
  history:{replaceState(){}},location:{origin:'isolated-app://test'},
  localStorage:{getItem:key=>pending&&key==='pending'?'restore-digest':null},
  Blob,AbortController,URL,setTimeout(){},clearTimeout(){},
 });
 return {window,node:id=>node('backup-'+id),downloads,uploads,filePicks,captures:()=>captures,
  revision:n=>{revision=n;},uploadStatus:n=>{uploadStatus=n;},
  lock(){unlocked=false;sharedDrive.disconnect();events.get('iwa-vault-locked')();},
 };
}

test('connected Drive can create and upload a fresh verified backup without a local export',async()=>{
 const p=backupPage(),upload=p.node('upload');
 await p.window.openEncryptedBackup();
 assert.equal(upload.disabled,false);
 assert.equal(p.node('create-options').hidden,false);
 assert.equal(p.node('upload-options').hidden,false);
 assert.equal(p.node('connect').hidden,true);
 assert.equal(upload.disabled,false);
 assert.equal(p.captures(),0);
 await upload.onclick();
 assert.equal(p.captures(),2);
 assert.match(p.uploads[0],/sealed-revision-1/);
 assert.equal(p.node('drive-status').textContent,'Uploaded to My Drive as backup.encrypted.json.');
 assert.equal(p.node('save').disabled,false);
 assert.deepEqual(p.downloads,[]);
 p.node('save').onclick();
 assert.deepEqual(p.downloads,['sequoia-complete.encrypted.json']);
 assert.match(p.node('create-status').textContent,/Chrome’s Downloads/);

 p.revision(2);
 await upload.onclick();
 assert.match(p.uploads[1],/sealed-revision-2/);
 p.lock();
 assert.equal(upload.disabled,true);
 assert.equal(p.node('save').disabled,true);
});

test('Drive authentication failure offers reconnect and retains the verified local download',async()=>{
 const p=backupPage();
 await p.window.openEncryptedBackup();
 assert.equal(p.node('connect').hidden,true);
 p.uploadStatus(401);
 await p.node('upload').onclick();
 assert.equal(p.uploads.length,1);
 assert.match(p.node('drive-status').textContent,/sign-in expired.*Reconnect/);
 assert.equal(p.node('upload').disabled,true);
 assert.equal(p.node('save').disabled,false);
});

test('first-run restore offers to load a Drive backup without creating or saving one',async()=>{
 const p=backupPage({hasVault:false});
 await p.window.openEncryptedBackup();
 assert.equal(p.node('title').textContent,'Restore from encrypted backup');
 assert.equal(p.node('create-options').hidden,true);
 assert.equal(p.node('upload-options').hidden,true);
 assert.equal(p.node('source-unlock').hidden,true);
 assert.equal(p.node('restore-intro').hidden,false);
 assert.equal(p.node('save').disabled,true);
 assert.equal(p.node('restore-sources').hidden,false);
 assert.equal(p.node('drive-options').hidden,true);
 assert.equal(p.node('file-options').hidden,true);
 assert.equal(p.node('verify-options').hidden,true);

 await p.node('restore-drive').onclick();
 assert.equal(p.node('restore-sources').hidden,true);
 assert.equal(p.node('drive-options').hidden,false);
 assert.equal(p.node('drive-restore-options').hidden,false);
 assert.equal(p.node('file-options').hidden,true);
 assert.equal(p.node('verify-options').hidden,false);
 assert.equal(p.node('list').disabled,false);
 assert.equal(p.node('upload').disabled,true);
 await p.node('list').onclick();
 assert.equal(p.node('download').disabled,false);
 await p.node('download').onclick();
 assert.equal(p.node('verify').disabled,false);
 assert.equal(p.node('save').disabled,true);
 assert.equal(p.node('drive-status').textContent,'Backup loaded for restore.');
 assert.equal(p.captures(),0);
 assert.deepEqual(p.downloads,[]);
 assert.deepEqual(p.uploads,[]);
});

test('interrupted restore keeps backup creation hidden even after a vault record was written',async()=>{
 const p=backupPage({pending:true});
 await p.window.openEncryptedBackup();
 assert.equal(p.node('create-options').hidden,true);
 assert.equal(p.node('upload-options').hidden,true);
 assert.equal(p.node('back').disabled,true);
 assert.match(p.node('status').textContent,/Finish the interrupted restore/);
});

test('Drive load and verification show progress and confirm each successful step',async()=>{
 const load=Promise.withResolvers(),verify=Promise.withResolvers(),verifying=Promise.withResolvers();
 const p=backupPage({hasVault:false,beforeLoad:()=>load.promise,
  beforeVerify:()=>{verifying.resolve();return verify.promise;},
 });
 await p.window.openEncryptedBackup();
 await p.node('restore-drive').onclick();
 await p.node('list').onclick();

 const loading=p.node('download').onclick();
 assert.equal(p.node('drive-progress').hidden,false);
 assert.match(p.node('drive-status').textContent,/Loading the selected/);
 assert.equal(p.node('verify').disabled,true);
 load.resolve();await loading;
 assert.equal(p.node('drive-progress').hidden,true);
 assert.equal(p.node('drive-status').textContent,'Backup loaded for restore.');
 assert.equal(p.node('verify').disabled,false);

 const checking=p.node('verify').onclick();
 assert.equal(p.node('verify-progress').hidden,false);
 await verifying.promise;
 assert.equal(p.node('verify-status').textContent,'Checking backup integrity…');
 assert.equal(p.node('restore').disabled,true);
 verify.resolve();await checking;
 assert.equal(p.node('verify-progress').hidden,true);
 assert.match(p.node('verify-status').textContent,/^Backup verified\./);
 assert.equal(p.node('restore').disabled,false);
 assert.deepEqual(p.downloads,[]);
});

test('the backup page reconnects through the same button and clears the old session first',async()=>{
 const signIn=Promise.withResolvers();
 let attempts=0;
 const p=backupPage({hasVault:false,beforeSignIn:()=>{if(++attempts===2)return signIn.promise;}});
 await p.window.openEncryptedBackup();
 const button=p.node('connect');
 assert.equal(button.textContent,'Connect Google Drive');
 await p.node('restore-drive').onclick();
 assert.equal(button.textContent,'Reconnect Google Drive');
 assert.equal(p.node('list').disabled,false);

 const reconnecting=button.onclick();
 assert.match(p.node('drive-connection').textContent,/disconnected/);
 assert.equal(p.node('list').disabled,true);
 assert.equal(button.disabled,true);
 signIn.resolve();
 await reconnecting;
 assert.equal(button.textContent,'Reconnect Google Drive');
 assert.equal(p.node('list').disabled,false);
 assert.equal(button.disabled,false);
});


test('local restore opens the file picker immediately and switching clears the staged backup',async()=>{
 let signIns=0;
 const p=backupPage({hasVault:false,beforeSignIn:()=>{signIns++;}});
 await p.window.openEncryptedBackup();
 p.node('restore-file').onclick();
 assert.deepEqual(p.filePicks,['backup-file']);
 assert.equal(p.node('drive-options').hidden,true);
 assert.equal(p.node('file-options').hidden,false);
 assert.equal(signIns,0);

 p.node('file').files=[{size:20,text:async()=>JSON.stringify({cipher:'local-ciphertext'})}];
 await p.node('file').onchange();
 assert.equal(p.node('verify').disabled,false);
 await p.node('verify').onclick();
 assert.match(p.node('verify-status').textContent,/^Backup verified\./);
 p.node('change-source').onclick();
 assert.equal(p.node('restore-sources').hidden,false);
 assert.equal(p.node('restore').disabled,true);
 assert.equal(p.node('review').textContent,'');

 await p.node('restore-drive').onclick();
 assert.equal(signIns,1);
 assert.equal(p.node('file-options').hidden,true);
 assert.equal(p.node('file').value,'');
 assert.equal(p.node('verify').disabled,true);
});
