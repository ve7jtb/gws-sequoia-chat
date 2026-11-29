import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import {createBackupDrive, DRIVE_SCOPE} from '../app/backup-drive.js';

const source=readFileSync(new URL('../app/backup-ui.js',import.meta.url),'utf8');
function backupPage({hasVault=true,pending=false}={}){
 const nodes=new Map(),events=new Map(),downloads=[],uploads=[];
 let unlocked=hasVault&&!pending,captures=0,revision=1,uploadStatus=200;
 const node=id=>{
  if(!nodes.has(id))nodes.set(id,{value:'',options:[],hidden:true,disabled:true,textContent:'',
   closest(){return this;},before(){},after(){},append(o){this.options.push(o);this.value||=o.value;},
   replaceChildren(){this.options=[];this.value='';},
   click(){if(this.download)downloads.push(this.download);},
  });
  return nodes.get(id);
 };
 const drive=createBackupDrive({fetcher:async(url,options)=>{
  if(options.method==='POST'){
   uploads.push(options.body);
   return Response.json({id:'test-backup',name:'backup.encrypted.json'},{status:uploadStatus});
  }
  if(url.endsWith('?alt=media'))return Response.json({format:'sequoia-complete-backup',version:2,cipher:'existing-backup'});
  assert.match(url,/\/drive\/v3\/files\?/);
  return Response.json({files:[{id:'test-backup',name:'backup.encrypted.json',modifiedTime:'2026-11-29'}]});
 }});
 const deps={
  Vault:class{lock(){}},
  load:async()=>hasVault?{}:null, evaluate(){}, extensionRp(){},
  capture:async()=>{captures++;return {revision};}, digest:async value=>JSON.stringify(value),
  browserStorage:()=>({}), recoveryVault:()=>({}), PENDING:'pending',
  createBackupDrive:()=>drive, DRIVE_SCOPE,
  runLoopbackPkceOAuth:async()=>({scope:DRIVE_SCOPE,token:'fixture-token',expiresIn:3600}),
  getLoopbackClientId(){},getLoopbackClientSecret(){},
  backupVaultSession:{unlocked:()=>unlocked,async create(snapshot){
   return {format:'sequoia-complete-backup',version:2,cipher:'sealed-revision-'+snapshot.revision};
  }},
  backupUnlockChoices:record=>record?{methods:[{id:'test-method'}],selected:'test-method'}:{methods:[],selected:null},
  detailedUnlockMethodLabel:()=> 'Test unlock method',
  createVaultPresenceMonitor:()=>({stop(){}}),
 };
 const window={addEventListener:(name,fn)=>events.set(name,fn)};
 vm.runInNewContext(source.replace(/^import .*;$/gm,''),{...deps,window,
  document:{getElementById:node,createElement:node,createComment(){},addEventListener(){}},
  history:{replaceState(){}},location:{origin:'isolated-app://test'},
  localStorage:{getItem:key=>pending&&key==='pending'?'restore-digest':null},
  Blob,AbortController,URL,setTimeout(){},clearTimeout(){},
 });
 return {window,node:id=>node('backup-'+id),downloads,uploads,captures:()=>captures,
  revision:n=>{revision=n;},uploadStatus:n=>{uploadStatus=n;},
  lock(){unlocked=false;events.get('iwa-vault-locked')();},
 };
}

test('connected Drive can create and upload a fresh verified backup without a local export',async()=>{
 const p=backupPage(),upload=p.node('upload');
 await p.window.openEncryptedBackup();
 assert.equal(upload.disabled,true);
 assert.equal(p.node('create-options').hidden,false);
 assert.equal(p.node('upload-options').hidden,false);
 await p.node('connect').onclick();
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
 await p.node('connect').onclick();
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

 await p.node('connect').onclick();
 assert.equal(p.node('list').disabled,false);
 assert.equal(p.node('upload').disabled,true);
 await p.node('list').onclick();
 assert.equal(p.node('download').disabled,false);
 assert.equal(p.node('download').textContent,'Load selected backup for restore');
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
