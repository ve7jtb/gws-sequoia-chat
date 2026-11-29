import {maxBytes} from './storage.js';

const textExtension=/\.(?:txt|text|md|markdown|mdown|mkd|mdx|rst|adoc|log|diff|patch|org|properties|service|csv|tsv|json|jsonl|xml|svg|yaml|yml|ini|toml|conf|cfg|eml|ics|html?|css|scss|js|mjs|cjs|ts|tsx|jsx|py|sh|zsh|bash|rs|go|c|h|cpp|hpp|java|kt|swift|sql|rb|php|lua|pl|ps1)$/i;
const markdownExtension=/\.(?:md|markdown|mdown|mkd|mdx)$/i;
const utf8=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});

export function isTextFile(name){
 return !name.includes('.')||textExtension.test(name)||/^\.(?:env|gitignore|gitattributes|editorconfig)$/i.test(name);
}

function readText(plain){
 try{
  const text=utf8.decode(plain);
  if(text.includes('\0'))throw Error();
  return text;
 }catch{
  throw Error('This file cannot be edited as UTF-8 text.');
 }finally{plain.fill(0);}
}

export function createLocalFileEditors({window,report,onSaved}){
 const sessions=new Map();
 const origin=window.location.origin;

 function open(id,store,newFile){
  if(!window.vaultIsUnlocked?.())throw Error('Unlock the vault first.');
  const existing=sessions.get(id);
  if(existing&&!existing.popup.closed){existing.popup.focus();return;}
  existing?.finish();
  // Open synchronously in the click handler so Chromium grants the popup.
  const popup=window.open('/local-file-editor.html','_blank','popup,width=900,height=660');
  if(!popup)throw Error('Allow pop-ups for this app to open the file editor.');
  const controller=new AbortController(),{signal}=controller;
  let port,ready=false,loaded=false,saving=false,name,revision,draftId,timeout,closedCheck;
  let sessionKey=id??Symbol();
  const session={popup,finish};
  sessions.set(sessionKey,session);

  function finish(){
   if(signal.aborted)return;
   controller.abort();
   window.clearTimeout(timeout);
   window.clearInterval(closedCheck);
   window.removeEventListener('message',bind);
   if(sessions.get(sessionKey)===session)sessions.delete(sessionKey);
   if(ready&&!popup.closed){
    // The editor drops its document and disables its close prompt before closing.
    port.postMessage({type:'lock'});
   }else if(!popup.closed)popup.close();
   port?.close();
  }

  async function load(){
   let file;
   try{
    if(newFile){
     id=await store.add(newFile,signal);
     signal.throwIfAborted();
     sessions.delete(sessionKey);
     sessionKey=id;
     sessions.set(sessionKey,session);
     onSaved();
    }
    file=await store.openEditor(id,signal);
    if(signal.aborted||!window.vaultIsUnlocked?.())return;
    name=file.name;
    revision=file.revision;
    draftId=file.draftId;
    const text=readText(file.plain);
    const draft=file.draft?readText(file.draft):null;
    loaded=true;
    port.postMessage({type:'document',name,text,draft,markdown:markdownExtension.test(name)});
   }catch(error){
    if(!signal.aborted){
     port.postMessage({type:'error',message:error.message});
     if(newFile)report(error.message);
    }
   }finally{file?.plain.fill(0);file?.draft?.fill(0);}
  }

  async function save(text,draft){
   if(!loaded||saving||signal.aborted||!window.vaultIsUnlocked?.())return;
   const errorType=draft?'draft-error':'save-error';
   if(!(draft&&text===null)&&(typeof text!=='string'||text.length>maxBytes||text.includes('\0'))){
    port.postMessage({type:errorType,message:'Save requires UTF-8 text up to 16 MiB.'});
    return;
   }
   saving=true;
   const bytes=text===null?null:new TextEncoder().encode(text);
   try{
    if(draft)draftId=await store.saveDraft(id,bytes,revision,draftId,signal);
    else{
     revision=await store.replace(id,name,bytes,revision,signal,draftId);
     draftId=null;
    }
    if(signal.aborted)return;
    port.postMessage({type:draft?'drafted':'saved'});
    if(!draft)onSaved();
   }catch(error){
    if(!signal.aborted)port.postMessage({type:errorType,message:error.message});
   }finally{
    if(bytes?.byteLength)bytes.fill(0);
    saving=false;
   }
  }

  function bind(event){
   if(signal.aborted||port||event.origin!==origin||event.source!==popup||event.data?.type!=='local-file-editor-ready')return;
   const channel=new window.MessageChannel();
   port=channel.port1;
   port.onmessage=({data})=>{
    if(signal.aborted)return;
    if(data?.type==='initialized'&&!ready){
     ready=true;
     window.clearTimeout(timeout);
     load();
    }else if(data?.type==='closed')finish();
    else if(data?.type==='activity'&&loaded)window.noteVaultActivity?.();
    else if(data?.type==='save'||data?.type==='draft')save(data.text,data.type==='draft');
   };
   popup.postMessage({type:'local-file-editor-bind'},origin,[channel.port2]);
  }

  window.addEventListener('message',bind);
  timeout=window.setTimeout(()=>{report('The file editor did not open.');finish();},8000);
  closedCheck=window.setInterval(()=>{if(popup.closed)finish();},500);
 }
 return {
  open,
  // Open the popup on the form submit gesture, then create the file once its
  // editor is ready. Blocked popups do not leave empty files behind.
  create:(name,store)=>open(null,store,new File([],name,{type:'text/plain'})),
  closeAll(){for(const session of sessions.values())session.finish();},
 };
}
