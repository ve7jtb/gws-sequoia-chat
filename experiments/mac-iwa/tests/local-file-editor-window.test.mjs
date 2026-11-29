import test from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {createLocalFileEditors} from '../app/local-files/editor-window.js';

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
