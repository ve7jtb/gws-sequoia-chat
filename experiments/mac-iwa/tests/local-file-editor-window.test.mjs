import test from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {createLocalFileEditors} from '../app/local-files/editor-window.js';
import {initializeLocalFiles} from '../app/local-files/ui.js';

test('only a bound editor reports activity, and lock ends its draft session',async t=>{
 const origin='isolated-app://editor-test',bound=Promise.withResolvers();
 const popup={
  closed:false,
  postMessage(message,target,ports){
   assert.equal(message.type,'local-file-editor-bind');
   assert.equal(target,origin);
   bound.resolve(ports[0]);
  },
  close(){this.closed=true;},
 };
 const window=Object.assign(new EventTarget(),{
  location:{origin},MessageChannel,setTimeout,clearTimeout,setInterval,clearInterval,
  open:()=>popup,vaultIsUnlocked:()=>true,
 });
 let activity=0,originalSaves=0;
 window.noteVaultActivity=()=>{activity++;};
 const editors=createLocalFileEditors({window,report:assert.fail,onSaved:()=>{originalSaves++;}});
 t.after(()=>editors.closeAll());
 const encode=text=>new TextEncoder().encode(text);
 const revision=new Uint8Array(12);
 editors.open('file',{
  async openEditor(){
   return {name:'sample.md',plain:encode('saved'),draft:encode('recovered'),revision,draftId:'old'};
  },
  async saveDraft(id,plain,base,draftId,signal){
   assert.equal(id,'file');
   assert.equal(new TextDecoder().decode(plain),'new draft');
   assert.equal(base,revision);
   assert.equal(draftId,'old');
   assert.equal(signal.aborted,false);
   return 'new';
  },
 });
 const announce=source=>window.dispatchEvent(Object.assign(new Event('message'),{
  origin,source,data:{type:'local-file-editor-ready'},
 }));
 announce({});
 assert.equal(activity,0);
 announce(popup);
 const port=await bound.promise;
 t.after(()=>port.close());
 const loaded=once(port,'message');
 port.postMessage({type:'activity'});
 port.postMessage({type:'initialized'});
 assert.deepEqual((await loaded)[0],{type:'document',name:'sample.md',text:'saved',draft:'recovered',markdown:true});
 assert.equal(activity,0);
 const saved=once(port,'message');
 port.postMessage({type:'activity'});
 port.postMessage({type:'draft',text:'new draft'});
 assert.equal((await saved)[0].type,'drafted');
 assert.equal(activity,1);
 assert.equal(originalSaves,0);
 const locked=once(port,'message');
 editors.closeAll();
 assert.equal((await locked)[0].type,'lock');
});

test('New file saves an empty encrypted-store entry and opens its editor',async t=>{
 const origin='isolated-app://editor-test',nodes=new Map(),popups=[],files=new Map();
 const document={getElementById(id){
  if(!nodes.has(id))nodes.set(id,{
   value:'',open:false,replaceChildren(){},
   showModal(){this.open=true;},close(){this.open=false;},
   reset(){
    document.getElementById('local-files-new-name').value='';
    document.getElementById('local-files-new-format').value='.md';
   },
  });
  return nodes.get(id);
 }};
 const $=id=>document.getElementById('local-files-'+id);
 const window=Object.assign(new EventTarget(),{
  location:{origin},MessageChannel,setTimeout,clearTimeout,setInterval,clearInterval,
  vaultIsUnlocked:()=>true,
  open(url){
   assert.equal(url,'/local-file-editor.html');
   const bound=Promise.withResolvers();
   const popup={closed:false,bound,close(){this.closed=true;},
    postMessage(_message,_origin,ports){bound.resolve(ports[0]);}};
   popups.push(popup);
   return popup;
  },
  localFiles:{
   async add(file,signal){
    signal.throwIfAborted();
    assert.equal(file.size,0);
    const id=crypto.randomUUID();
    files.set(id,file.name);
    return id;
   },
   async openEditor(id){
    assert(files.has(id),'the encrypted file must exist before editor load');
    return {name:files.get(id),plain:new Uint8Array(),draft:null,draftId:null,revision:new Uint8Array(12)};
   },
   async list(){return [];},
  },
 });
 t.after(()=>window.dispatchEvent(new Event('iwa-vault-locked')));
 initializeLocalFiles({window,document});
 const submit=()=> $('new-form').onsubmit(new Event('submit',{cancelable:true}));
 $('new').onclick();
 $('new-name').value='folder/file';
 submit();
 assert.match($('new-error').textContent,/valid file name/);
 $('new-name').value='mismatch.txt';
 submit();
 assert.match($('new-error').textContent,/selected format/);
 assert.equal(popups.length,0);
 assert.equal(files.size,0);
 $('new-cancel').onclick();
 assert.equal($('new-dialog').open,false);

 for(const [base,extension,name] of [['notes','.md','notes.md'],['memo.txt','.txt','memo.txt']]){
  $('new').onclick();
  $('new-name').value=base;
  $('new-format').value=extension;
  submit();
  assert.equal($('new-dialog').open,false);
  const popup=popups.at(-1);
  // Creation starts only once the popup has opened and bound its editor.
  assert(![...files.values()].includes(name));
  window.dispatchEvent(Object.assign(new Event('message'),{
   origin,source:popup,data:{type:'local-file-editor-ready'},
  }));
  const port=await popup.bound.promise;
  t.after(()=>port.close());
  const loaded=once(port,'message');
  port.postMessage({type:'initialized'});
  assert.deepEqual((await loaded)[0],{type:'document',name,text:'',draft:null,markdown:extension==='.md'});
 }
});
