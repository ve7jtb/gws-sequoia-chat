// Render the production panes in a disposable headless browser with synthetic
// storage adapters. No Google token, SSH login, real vault or card is involved.
import assert from 'node:assert/strict';
import {mkdtemp,readFile,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {build} from 'esbuild';

const folder=await mkdtemp(path.join(tmpdir(),'iwa-file-panes-'));
try{
 const html=await readFile(new URL('../app/index.html',import.meta.url),'utf8');
 const controls=html.slice(html.indexOf('<p id="file-transfer-status"'),html.indexOf('<details><summary>Manage encrypted vault files'));
 const module=await build({entryPoints:[new URL('../app/local-files/panes.js',import.meta.url).pathname],bundle:true,write:false,format:'iife',globalName:'panes'});
 async function exercise(){
  const assert=(condition,message)=>{if(!condition)throw Error(message);};
  const tick=()=>new Promise(resolve=>setTimeout(resolve,10));
  try{
   const item=id=>({id,fingerprint:id,certificate:id,email:id+'@example.invalid'}),keys=['own1','own2'].map(item),contacts=['alice','bob'].map(item);
   const writes=[],imports=[],sftpWrites=[],edited=[];
   let signedIn=false,authorize,attempts=0,reads=0;
   window.vaultIsUnlocked=()=>true;
   window.localFiles={add:async file=>imports.push([file.name,file.size]),list:async()=>[{id:'file',size:3,name:'notes.md'}],open:async()=>{reads++;return {name:'notes.md',plain:Uint8Array.of(1,2,3)};}};
   window.fileSftpSessions=()=>[{id:'session',label:'user@host',transfer:async(op,fields)=>{
    if(op==='put'){
     // Match the SSH worker, which takes ownership of the upload buffer.
     const bytes=structuredClone(fields.bytes,{transfer:[fields.bytes.buffer]});
     sftpWrites.push([fields.directory,fields.name,[...bytes]]);
     return;
    }
    return fields.directory==='.'?{directory:'/home/user',entries:[{name:'uploads',directory:true}]}:
     {directory:fields.directory,entries:[]};
   }}];
   panes.initializeFilePanes({drive:async()=>({browseFolder:async()=>{if(!signedIn)throw Error('Sign in to Google');return {entries:[]};},writeFile:async(...args)=>writes.push(args.slice(0,4).map(v=>v instanceof Uint8Array?[...v]:v))}),
    connectDrive:async(signal,onSignIn)=>{
     if(signedIn)return;
     attempts++;onSignIn();
     const approved=await new Promise(resolve=>{authorize=resolve;});
     signal.throwIfAborted();
     if(!approved)throw Error('Google sign-in cancelled.');
     signedIn=true;
    },
    own:()=>keys,contacts:()=>contacts,identityLabel:i=>i.id,contactLabel:i=>i.email,editFile:file=>edited.push(file.id),changed:async()=>{},
    encrypt:async(name,data,choice)=>{const count=choice.mode==='others'?4:2;assert(JSON.parse(choice.binding).length===count,'Every reviewed recipient key is bound');return Uint8Array.of(42);}});
   window.dispatchEvent(new Event('iwa-files-open'));await tick();
   const [left,right]=document.querySelectorAll('.file-pane'),row=left.querySelector('li button'),dialog=document.querySelector('dialog');
   row.dispatchEvent(new MouseEvent('dblclick',{bubbles:true}));
   row.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true}));
   assert(edited.join(',')==='file,file','Double-click and Enter open the vault file in the editor');
   function dragTo(target){
    const row=left.querySelector("li button");
    const transfer=new DataTransfer();
    row.dispatchEvent(new DragEvent('dragstart',{bubbles:true,dataTransfer:transfer}));
    const hover=new DragEvent('dragover',{bubbles:true,cancelable:true,dataTransfer:transfer});
    target.dispatchEvent(hover);assert(hover.defaultPrevented,'Target accepts the internal drag');
    target.dispatchEvent(new DragEvent('drop',{bubbles:true,cancelable:true,dataTransfer:transfer}));
    row.dispatchEvent(new DragEvent('dragend',{bubbles:true,dataTransfer:transfer}));
   }
   dragTo(right);await tick();
   assert(dialog.open&&document.querySelector('#file-copy-mode').value==='self','Drop opens self-encryption review');
   const mode=document.querySelector('#file-copy-mode');mode.value='others';mode.dispatchEvent(new Event('change'));
   for(const box of document.querySelectorAll('#file-copy-peers input'))box.click();
   document.querySelector('#file-copy-accept').click();await tick();
   assert(attempts===1&&reads===0&&!writes.length,'Copy waits for sign-in before reading the vault');
   authorize(false);await tick();
   assert(reads===0&&!writes.length&&document.querySelector('#file-transfer-status').textContent.includes('cancelled'),'Cancelled login never reads or uploads');
   dragTo(right);await tick();
   mode.value='others';mode.dispatchEvent(new Event('change'));
   for(const box of document.querySelectorAll('#file-copy-peers input'))box.click();
   document.querySelector('#file-copy-accept').click();await tick();
   authorize(true);await tick();await tick();
   assert(attempts===2&&writes.length===1,'One copy resumes after successful sign-in');
   assert(JSON.stringify(writes[0])===JSON.stringify(['root','notes.md.pgp',[42],true]),'Encrypted Drive output '+JSON.stringify(writes)+' '+document.querySelector('#file-transfer-status').textContent+' '+dialog.open+' '+document.querySelector('#file-copy-coverage').textContent);
   row.click();left.lastElementChild.click();mode.value='original';mode.dispatchEvent(new Event('change'));
   document.querySelector('#file-copy-accept').click();await tick();await tick();
   assert(attempts===2,'Connected Drive never starts another sign-in');
   assert(JSON.stringify(writes[1])===JSON.stringify(['root','notes.md',[1,2,3],false]),'Original bytes via keyboard-accessible button');
   assert([...right.querySelector('select').options].some(o=>o.value==='session'),'Connected SFTP session available');
   const picker=right.querySelector('select');
   // Supply a directory handle fixture for the native OS chooser.
   const folderFile={kind:'file',name:'from-folder.eml',getFile:async()=>({size:2,arrayBuffer:async()=>Uint8Array.of(255,0).buffer})};
   const directory={name:'Picked folder',async *values(){yield folderFile;}};
   window.showDirectoryPicker=async()=>directory;
   picker.value='local';picker.dispatchEvent(new Event('change'));
   for(let i=0;i<100&&!right.querySelector('li button');i++)await tick();
   right.querySelector('li button').click();right.lastElementChild.click();
   for(let i=0;i<100&&!imports.length;i++)await tick();
   assert(JSON.stringify(imports[0])===JSON.stringify(['from-folder.eml',2]),'Import local folder file '+JSON.stringify(imports)+' '+document.querySelector('#file-transfer-status').textContent);
   picker.value='session';picker.dispatchEvent(new Event('change'));await tick();
   assert(right.querySelector('.file-path').textContent==='user@host · /home/user','Browse open SFTP session');
   dragTo(right.querySelector('li button'));await tick();
   const summary=document.querySelector('#file-copy-summary');
   assert(dialog.open&&summary.textContent.includes('notes.md.pgp')&&summary.textContent.includes('/home/user/uploads'),'Drop on remote folder reviews exact location and encrypted filename '+summary.textContent+' '+document.querySelector('#file-transfer-status').textContent);
   document.querySelector('#file-copy-accept').click();await tick();await tick();
   assert(JSON.stringify(sftpWrites[0])===JSON.stringify(['/home/user/uploads','notes.md.pgp',[42]]),'SFTP encrypted copy reaches selected folder');
   dragTo(right);await tick();
   mode.value='original';mode.dispatchEvent(new Event('change'));
   document.querySelector('#file-copy-accept').click();await tick();await tick();
   assert(JSON.stringify(sftpWrites[1])===JSON.stringify(['/home/user','notes.md',[1,2,3]]),'SFTP original copy reaches open folder byte for byte');
   const status=document.querySelector('#file-transfer-status');
   assert(status.dataset.state==='success'&&status.textContent.includes('Copy complete.')&&
    status.textContent.includes('notes.md')&&status.textContent.includes('/home/user'),'SFTP completion shows the actual filename and path');
   picker.value='drive';picker.dispatchEvent(new Event('change'));await tick();
   signedIn=false;
   dragTo(right);await tick();
   document.querySelector('#file-copy-accept').click();await tick();
   const readsBeforeLock=reads;
   window.dispatchEvent(new Event('iwa-vault-locked'));
   authorize(true);await tick();
   assert(reads===readsBeforeLock&&writes.length===2,'Vault lock discards the queued copy');
   assert(!left.querySelector('li'),'Lock clears filenames');
   document.body.textContent='PASS file panes';
  }catch(error){document.body.textContent='FAIL '+error.message;}
 }
 const file=path.join(folder,'test.html');await writeFile(file,`<meta http-equiv="Content-Security-Policy" content="form-action 'none'">`+controls+'<script>' +module.outputFiles[0].text+'\n('+exercise.toString()+')();</script>');
 const output=execFileSync(process.env.CHROME_BIN||'/Applications/Chromium.app/Contents/MacOS/Chromium',
  ['--headless','--disable-gpu','--disable-background-networking','--no-first-run','--user-data-dir='+path.join(folder,'profile'),'--virtual-time-budget=10000','--dump-dom','file://'+file],{encoding:'utf8',timeout:30000,stdio:['ignore','pipe','pipe']});
 assert.ok(output.includes('<body>PASS file panes</body>'),output.match(/<body>FAIL [^<]*/)?.[0]||'Browser check did not complete');
 console.log('PASS editor gestures, Drive and SFTP drag-and-drop, encrypted and original copies, and lock cleanup');
}finally{await rm(folder,{recursive:true,force:true});}
