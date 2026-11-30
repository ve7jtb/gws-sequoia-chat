import {createLocalFileEditors,isTextFile} from './editor-window.js';

export function initializeLocalFiles({window,document,exportPgp,importPgp}){
 const $=id=>document.getElementById('local-files-'+id);
 const panel=$('tab'),picker=$('upload'),list=$('list'),status=$('status');
 const newDialog=$('new-dialog'),newForm=$('new-form'),newName=$('new-name'),newFormat=$('new-format'),newError=$('new-error');
 let running=null;
 const downloads=new Map();
 const editors=createLocalFileEditors({window,report:message=>{status.textContent=message;},onSaved:()=>run(refresh)});

 function revoke(url){
  clearTimeout(downloads.get(url));
  downloads.delete(url);
  URL.revokeObjectURL(url);
 }
 function clear(){
  running?.abort();
  editors.closeAll();
  if(newDialog.open)newDialog.close();
  newForm.reset();
  newError.textContent='';
  picker.value='';
  $('verify-import').hidden=true;
  list.replaceChildren();
  status.textContent='';
  refreshUnlockKey();
  for(const url of downloads.keys())revoke(url);
  panel.hidden=true;
  document.getElementById('local-files').hidden=true;
 }
 $('new').onclick=()=>{
  if(!window.vaultIsUnlocked?.()||newDialog.open)return;
  newForm.reset();
  newError.textContent='';
  newDialog.showModal();
 };
 $('new-cancel').onclick=()=>newDialog.close();
 newForm.onsubmit=event=>{
  event.preventDefault();
  if(!window.vaultIsUnlocked?.())return;
  const base=newName.value.trim(),extension=newFormat.value;
  if(extension!=='.md'&&extension!=='.txt'){
   newError.textContent='Choose Markdown or plain text.';
   return;
  }
  const suffix=base.match(/\.(?:md|txt)$/i)?.[0].toLowerCase();
  if(suffix&&suffix!==extension){
   newError.textContent='The file extension must match the selected format.';
   return;
  }
  const name=suffix?base:base+extension;
  if(!base||base==='.'||base==='..'||/[\\/\x00-\x1f\x7f]/.test(base)||name.length>255){
   newError.textContent='Enter a valid file name of up to 255 characters including the extension.';
   return;
  }
  try{
   editors.create(name,window.localFiles);
   newDialog.close();
   newForm.reset();
  }catch(error){newError.textContent=error.message;}
 };
 function refreshUnlockKey(){
  const serial=window.monitoredVaultUnlockSerial?.();
  const label=$('unlock-key');
  label.hidden=!serial;
  label.textContent=serial?'Vault auto-lock monitors the key used to unlock: SN# '+serial+'.':'';
 }
 function showDownload({name,plain}){
  try{
   const url=URL.createObjectURL(new Blob([plain],{type:'application/octet-stream'}));
   downloads.set(url,setTimeout(()=>revoke(url),30000));
   const link=document.createElement('a');
   link.href=url;
   link.download=name;
   link.click();
  }finally{plain.fill(0);}
 }
 function editFile(file){
  editors.open(file.id,window.localFiles);
 }
 function render(files){
  list.replaceChildren();
  for(const file of files){
   const row=document.createElement('li');
   const details=document.createElement('span');
   details.textContent=file.unreadable?'File could not be authenticated':file.name+' · '+file.size.toLocaleString()+' bytes';
   row.append(details);
   if(!file.unreadable){
    if(isTextFile(file.name)){
     const edit=document.createElement('button');
     edit.textContent='Edit';
     edit.onclick=()=>{
      try{editFile(file);}
      catch(error){status.textContent=error.message;}
     };
     row.append(edit);
    }
    const download=document.createElement('button');
    download.textContent='Download original';
    download.onclick=()=>run(async(store,signal)=>{
     const result=await store.open(file.id,signal);
     if(signal.aborted){result.plain.fill(0);return;}
     showDownload(result);
    });
    row.append(download);
   if(exportPgp){
    const encrypted=document.createElement('button');
    encrypted.textContent='Export file…';
    encrypted.onclick=()=>exportPgp(file);
    row.append(encrypted);
   }
   }
   const remove=document.createElement('button');
   remove.textContent='Delete';
   remove.onclick=()=>run(async(store,signal)=>{
    if(!window.confirm('Permanently delete this encrypted local file?'))return;
    await store.remove(file.id,signal);
    await refresh(store,signal);
   });
   row.append(remove);
   list.append(row);
  }
 }
 async function refresh(store,signal){
  const files=await store.list(signal);
  if(signal.aborted)return;
  render(files);
  status.textContent=files.length?'':'No local files yet.';
 }
 async function run(fn){
  if(running||!window.vaultIsUnlocked?.())return;
  running=new AbortController();
  const {signal}=running;
  $('add').disabled=true;
  status.textContent='Working…';
  try{
   await fn(window.localFiles,signal);
   if(!signal.aborted&&status.textContent==='Working…')status.textContent='';
  }catch(error){if(!signal.aborted)status.textContent=error.message;}
  finally{running=null;$('add').disabled=false;}
 }
 $('add').onclick=()=>{
  const file=picker.files[0];
  if(!file){status.textContent='Choose a file first.';return;}
  run(async(store,signal)=>{
   await store.add(file,signal);
   if(signal.aborted)return;
   picker.value='';
   $('verify-import').hidden=true;
   await refresh(store,signal);
   if(!signal.aborted)status.textContent='File encrypted and saved.';
  });
 };
 picker.onchange=()=>{
  $('verify-import').hidden=!importPgp||!/\.pgp$/i.test(picker.files[0]?.name||'');
 };
 $('verify-import').onclick=()=>{
  const file=picker.files[0];
  if(file&&importPgp)importPgp(file).catch(error=>{if(window.vaultIsUnlocked?.())status.textContent=error.message;});
 };
 panel.onclick=()=>run(refresh);
 window.addEventListener('iwa-vault-locked',clear);
 window.addEventListener('pagehide',clear);
 window.addEventListener('iwa-vault-unlocked',()=>{panel.hidden=false;refreshUnlockKey();});
 panel.hidden=!window.vaultIsUnlocked?.();
 refreshUnlockKey();
 return {refresh:()=>run(refresh),editFile};
}
