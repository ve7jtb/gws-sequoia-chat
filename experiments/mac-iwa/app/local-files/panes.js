import {copyEntry,recipientBinding,recipientsFor} from './transfer.js';
import {vaultLocation,localLocation,driveLocation,sftpLocation} from './locations.js';
import {isTextFile} from './editor-window.js';
import {maxBytes} from './storage.js';

export function initializeFilePanes({drive,connectDrive,own,contacts,identityLabel,contactLabel,encrypt,verify,editFile,changed}){
 const $=id=>document.getElementById(id);
 const make=(tag,text)=>{const el=document.createElement(tag);el.textContent=text||'';return el;};
 const root=$('file-panes'),status=$('file-transfer-status'),dialog=$('file-copy-dialog');
 const mode=$('file-copy-mode'),signer=$('file-copy-sign'),peers=$('file-copy-peers'),accept=$('file-copy-accept');
 let active,drag,cancelReview,locked=true;
 const panes=[];
 const folderRows=new WeakMap();
 const rowType='application/x-sequoia-row';
 const sessions=()=>window.fileSftpSessions?.()||[];
 const permitted=()=>window.vaultIsUnlocked?.()&&!locked;
 function report(message='',state=''){
  status.dataset.state=state;
  status.textContent=message;
 }
 function choices(pane){
  const selected=pane.location.value;
  const opts=[['vault','Encrypted vault'],['drive','Google Drive'],['local','Local folder…'],...sessions().map(s=>[s.id,'SFTP · '+s.label])];
  pane.location.replaceChildren(...opts.map(([id,label])=>new Option(label,id)));
  pane.location.value=opts.some(([id])=>id===selected)?selected:pane.initial;
 }
 function reset(pane){
  pane.loading?.abort();pane.loading=null;pane.selected=null;pane.ready=false;pane.rows.replaceChildren();pane.copy.disabled=true;
 }
 async function load(pane){
  reset(pane);if(!permitted())return;
  const place=pane.stack.at(-1);
  pane.path.textContent=place?.destination||pane.stack.map(p=>p.label).join(' / ');
  pane.up.disabled=pane.stack.length<2;pane.folder.hidden=pane.current!=='local';
  if(!place)return;
  const controller=new AbortController();pane.loading=controller;
  try{
   const entries=await place.list(controller.signal);controller.signal.throwIfAborted();
   pane.path.textContent=place.destination||pane.path.textContent;
   entries.sort((a,b)=>Number(!!b.directory)-Number(!!a.directory)||a.name.localeCompare(b.name));
   for(const row of entries){
    const li=make('li'),button=make('button',(row.directory?'▸ ':'')+row.name);
    button.disabled=!!row.unavailable;button.type='button';
    if(row.directory){
     button.onclick=()=>{if(active)return;pane.stack.push(place.child(row));load(pane);};
     folderRows.set(button,()=>place.child(row));
    }
    else{
     button.setAttribute('aria-pressed','false');button.draggable=!button.disabled;
     button.onclick=()=>{
      pane.rows.querySelector('[aria-pressed=true]')?.setAttribute('aria-pressed','false');
      button.setAttribute('aria-pressed','true');pane.selected=row;pane.copy.disabled=false;
     };
     if(place.vault&&editFile&&isTextFile(row.name)){
      button.title='Double-click or press Enter to edit';
      const open=()=>{
       if(active||!permitted())return;
       try{editFile(row);}catch(error){status.textContent=error.message;}
      };
      button.ondblclick=open;
      button.onkeydown=e=>{if(e.key==='Enter'&&!e.repeat){e.preventDefault();open();}};
     }
     button.ondragstart=e=>{if(active||!permitted()){e.preventDefault();return;}
      drag={pane,place,row};e.dataTransfer.effectAllowed='copy';e.dataTransfer.setData(rowType,'selected');};
     button.ondragend=()=>{drag=null;};
    }
    li.append(button);pane.rows.append(li);
   }
   pane.ready=true;
   if(!entries.length)pane.rows.append(make('li','Empty folder'));
  }catch(error){if(!controller.signal.aborted)pane.rows.replaceChildren(make('li',error.message));}
 }
 async function choose(pane){
  if(active||!permitted())return;
  const value=pane.location.value;
  let place;
  if(value==='local'){
   const controller=new AbortController();reset(pane);pane.loading=controller;
   try{const handle=await window.showDirectoryPicker({mode:'readwrite'});controller.signal.throwIfAborted();place=localLocation(handle);}
   catch(error){if(controller.signal.aborted)return;pane.location.value=pane.current;if(error.name!=='AbortError')status.textContent=error.message;await load(pane);return;}
  }else if(value==='drive')place=driveLocation(drive);
  else if(value==='vault')place=vaultLocation(window.localFiles);
  else{const session=sessions().find(s=>s.id===value);if(!session)throw Error('SSH session closed.');place=sftpLocation(session);}
  pane.current=value;pane.stack=[place];await load(pane);
 }

 async function review(target,entry){
  const local=target.vault,pgp=local&&/\.pgp$/i.test(entry.name);
  if(local&&!pgp)return {mode:'original'};
  const ids=own(),trusted=contacts();
  mode.replaceChildren(...(local?[['original','Store original .pgp'],['verify','Decrypt and verify before importing']]:
   [['self','Encrypt to all my eligible keys'],['others','Encrypt to myself and other recipients'],['original','Copy original file']]).map(([v,l])=>new Option(l,v)));
  signer.replaceChildren(...ids.map(i=>new Option(identityLabel(i),i.id)));
  peers.replaceChildren(...trusted.map(contact=>{
   const label=make('label'),input=make('input');
   input.type='checkbox';input.value=contact.id;
   label.append(input,document.createTextNode(contactLabel(contact)));return label;
  }));
  const destination=target.destination||target.label;
  let result;
  function update(){
   result=null;accept.disabled=true;
   const encrypted=['self','others'].includes(mode.value);
   $('file-copy-summary').textContent=entry.name+(encrypted?'.pgp':'')+' → '+destination;
   accept.textContent=encrypted?'Encrypt and copy':mode.value==='verify'?'Decrypt and verify':'Copy file';
   $('file-copy-sign-label').hidden=!encrypted;$('file-copy-peer-label').hidden=mode.value!=='others';
   try{
    if(!encrypted){result={mode:mode.value};$('file-copy-coverage').textContent=local?'':'The destination receives the original file bytes.';}
    else{
     const selected=ids.find(i=>i.id===signer.value);
     const extra=mode.value==='others'?[...peers.querySelectorAll('input:checked')].map(o=>trusted.find(c=>c.id===o.value)):[];
     if(mode.value==='others'&&!extra.length)throw Error('Select one or more trusted recipients.');
     const plan=recipientsFor(selected,ids,extra);
     $('file-copy-coverage').textContent='Encrypted for '+plan.rows.map(r=>r.email+' · '+r.fingerprint.slice(-12)).join(', ')+'.'+
      (plan.excluded.length?' Other wire format (excluded): '+plan.excluded.map(identityLabel).join(', ')+'.':'')+
      (plan.rows.some(r=>r.pqEncryption===false)?' Includes classical encryption.':'')+(selected.pqSigning===false?' Uses a classical signature.':'');
     result={mode:mode.value,signer:selected.id,peers:extra.map(c=>c.id),binding:recipientBinding(plan.rows)};
    }
    accept.disabled=false;
   }catch(error){$('file-copy-coverage').textContent=error.message;}
  }
  mode.onchange=signer.onchange=peers.onchange=update;update();
  return new Promise(resolve=>{
   const cancel=$('file-copy-cancel');
   const finish=approved=>{
    cancelReview=null;accept.onclick=cancel.onclick=dialog.oncancel=null;
    signer.replaceChildren();peers.replaceChildren();
    $('file-copy-summary').textContent=$('file-copy-coverage').textContent='';
    dialog.close();resolve(approved);
   };
   cancelReview=()=>finish(null);
   cancel.onclick=cancelReview;
   dialog.oncancel=event=>{event.preventDefault();cancelReview();};
   accept.onclick=()=>finish(result);
   dialog.showModal();
  });
 }
 async function transfer(source,targetPane,entry,folder){
  if(active||!permitted()||!entry)return;
  const target=folder||targetPane.stack.at(-1);
  // My Drive is a known destination even when its listing requires sign-in.
  if(!target||(!targetPane.ready&&!target.root)){report('Open the destination folder first.','error');return;}
  if(source===target||source.vault&&target.vault){report('Choose a different destination.','error');return;}
  const controller=new AbortController();active=controller;root.inert=true;report();
  try{
   if(folder){
    report('Checking destination folder…','working');
    await folder.list(controller.signal);
    controller.signal.throwIfAborted();
    report();
   }
   const choice=await review(target,entry);if(!choice)return;
   controller.signal.throwIfAborted();
   // Keep only the reviewed selection while Google is open. Read and sign
   // the source file after the configured account has been verified.
   if(target.drive&&connectDrive)await connectDrive(controller.signal,()=>report('Sign in to Google to continue this copy…','working'));
   controller.signal.throwIfAborted();report('Copying '+entry.name+'…','working');
   const outputName=await copyEntry({source,target,entry,choice,encrypt,verify,signal:controller.signal});
   controller.signal.throwIfAborted();
   if(choice.mode==='verify')report('Continue in the verification dialog.','working');
   else report('Copy complete. '+outputName+' → '+(target.destination||target.label),'success');
   if(panes.includes(targetPane))await load(targetPane);if(target.vault)await changed();
  }catch(error){if(!controller.signal.aborted)report(error.message,'error');}
  finally{active=null;root.inert=false;}
 }
 // Chromium may deliver a drop to a child of either pane. Retain the
 // original source location for the entire drag and honor any folder row.
 function canDrop(event){
  return permitted()&&!active&&event.dataTransfer.types.some(type=>type==='Files'||type===rowType&&drag);
 }
 function drop(event,pane){
  event.preventDefault();
  pane.box.classList.remove('drag-target');
  if(!canDrop(event))return;
  const folder=folderRows.get(event.target.closest('button'))?.();
  if(drag&&event.dataTransfer.types.includes(rowType)){
   const {pane:from,place,row}=drag;drag=null;
   if(from!==pane||folder)transfer(place,pane,row,folder);
   return;
  }
  const [file]=event.dataTransfer.files;
  if(event.dataTransfer.files.length!==1||!file||file.size>maxBytes){status.textContent='Drop one file up to 16 MiB.';return;}
  transfer({read:async()=>new Uint8Array(await file.arrayBuffer())},pane,file,folder);
 }
 for(const [index,initial] of ['vault','drive'].entries()){
  const box=make('section');box.className='file-pane';
  const location=make('select'),path=make('p'),rows=make('ul'),up=make('button','Up'),refresh=make('button','Refresh'),copy=make('button',index?'Copy to left pane':'Copy to right pane');
  location.setAttribute('aria-label',(index?'Right':'Left')+' file location');path.className='file-path';
  const folder=make('button','Choose folder…');folder.hidden=true;
  const pane={location,initial,current:initial,path,rows,up,copy,folder,stack:[],box};
  folder.onclick=()=>choose(pane);
  panes.push(pane);choices(pane);location.value=initial;
  location.onchange=()=>choose(pane).catch(e=>{status.textContent=e.message;});
  up.onclick=()=>{if(pane.stack.length>1){pane.stack.pop();load(pane);}};
  refresh.onclick=()=>load(pane);copy.onclick=()=>transfer(pane.stack.at(-1),panes[1-index],pane.selected);
  box.ondragover=e=>{if(canDrop(e)){e.preventDefault();e.dataTransfer.dropEffect='copy';box.classList.add('drag-target');}};
  box.ondragleave=()=>box.classList.remove('drag-target');
  box.ondrop=e=>drop(e,pane);
  box.append(location,path,up,refresh,folder,rows,copy);root.append(box);
 }
 function clear(){
  locked=true;active?.abort();drag=null;cancelReview?.();report();
  for(const p of panes){reset(p);p.path.textContent='';p.stack=[];p.folder.hidden=true;p.current=p.initial;choices(p);p.location.value=p.initial;}
 }
 window.addEventListener('iwa-files-open',()=>{locked=false;for(const p of panes){if(p.stack.length)load(p);else choose(p);}});
 window.addEventListener('iwa-sftp-sessions',()=>{for(const p of panes){choices(p);if(p.current!==p.location.value&&permitted()){active?.abort();cancelReview?.();p.current=p.initial;p.location.value=p.initial;p.stack=[p.initial==='vault'?vaultLocation(window.localFiles):driveLocation(drive)];load(p);}}});
 window.addEventListener('iwa-account-changed',()=>{
  active?.abort();cancelReview?.();report();
  for(const p of panes)if(p.current==='drive'){
   p.stack=[driveLocation(drive)];load(p);
  }
 });
 window.addEventListener('iwa-google-account',()=>{
  if(active||!permitted())return;
  for(const p of panes)if(p.current==='drive')load(p);
 });
 window.addEventListener('iwa-vault-locked',clear);window.addEventListener('pagehide',clear);
 return {quickExport(file,toDrive){
  const target=toDrive?driveLocation(drive):{label:'Downloads',write(name,data,encrypted,signal){
   signal.throwIfAborted();
   const url=URL.createObjectURL(new Blob([data],{type:encrypted?'application/pgp-encrypted':'application/octet-stream'}));
   const link=document.createElement('a');link.href=url;link.download=name;link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
  }};
  return transfer(vaultLocation(window.localFiles),{ready:true,stack:[target]},file);
 }};
}
