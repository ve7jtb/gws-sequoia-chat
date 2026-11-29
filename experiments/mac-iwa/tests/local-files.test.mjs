import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import * as wasm from '../app/wasm/sequoia_iwa_verify.js';
import {Vault,b64,random} from '../app/vault/core.js';
import {operateLocalFile} from '../app/local-files/crypto.js';
import {createLocalFileStore} from '../app/local-files/store.js';
import {initializeLocalFiles} from '../app/local-files/ui.js';

await wasm.default({module_or_path:await readFile(new URL('../app/wasm/sequoia_iwa_verify_bg.wasm',import.meta.url))});
const operate=(op,input)=>operateLocalFile(wasm,op,input);

test('Local files shows the monitored unlock key and clears it on lock',()=>{
 const nodes=new Map();
 const document={getElementById(id){
  if(!nodes.has(id))nodes.set(id,{replaceChildren(){},reset(){}});
  return nodes.get(id);
 }};
 const window=new EventTarget();
 window.location={origin:'https://iwa.example.invalid'};
 let serial=null;
 window.vaultIsUnlocked=()=>serial!==null;
 window.monitoredVaultUnlockSerial=()=>serial;
 initializeLocalFiles({window,document});
 const label=document.getElementById('local-files-unlock-key');
 assert.equal(label.hidden,true);
 for(const key of ['41088008','41088353']){
  serial=key;
  window.dispatchEvent(new Event('iwa-vault-unlocked'));
  assert.equal(label.hidden,false);
  assert.match(label.textContent,new RegExp('SN# '+key));
  serial=null;
  window.dispatchEvent(new Event('iwa-vault-locked'));
  assert.equal(label.hidden,true);
  assert.equal(label.textContent,'');
 }
});

test('hybrid file envelopes authenticate both KEM components, metadata and contents',async()=>{
 const vaultId=crypto.randomUUID(),keyId=crypto.randomUUID(),id=crypto.randomUUID();
 const binding={vaultId,keyId};
 const pair=await operate('generate',binding);
 const payload=Uint8Array.of(0,1,2,255,128);
 const sealed=await operate('seal',{...binding,id,publicKey:pair.publicKey,name:'fixture.bin',plain:payload.slice()});
 const reveal=row=>operate('open',{...binding,...pair,row});
 const {name,plain}=await reveal(sealed);
 assert.equal(name,'fixture.bin');
 assert.deepEqual(plain,payload);
 for(const [field,offset] of [['capsule',0],['capsule',1568],['nameBox',0],['fileBox',0]]){
  const tampered=structuredClone(sealed);
  tampered[field][offset]^=1;
  await assert.rejects(reveal(tampered));
 }
 await assert.rejects(reveal({...sealed,id:crypto.randomUUID()}));
 await assert.rejects(operate('open',{...binding,...pair,vaultId:crypto.randomUUID(),row:sealed}));
 const other=await operate('generate',binding);
 await assert.rejects(operate('open',{...binding,...pair,seed:other.seed,row:sealed}));
 const empty=await operate('seal',{...binding,id,publicKey:pair.publicKey,name:'empty',plain:new Uint8Array()});
 assert.equal((await reveal(empty)).plain.length,0);
});

test('file key survives vault restore, with ciphertext scoped to the original vault',async()=>{
 let vault=new Vault();
 const secret=random(32);
 const wrapper={id:crypto.randomUUID(),type:'prf',name:'Fixture PRF',binding:{credentialId:b64(random(32))}};
 await vault.create(wrapper,secret);
 const records=new Map();
 const storage={
  async list(vaultId){return [...records.values()].filter(row=>row.vaultId===vaultId);},
  async read(vaultId,id){return records.get(vaultId+id);},
  async add(row){records.set(row.vaultId+row.id,row);},
  async replace(row,revision,signal,draftId){
   const key=row.vaultId+row.id;
   const current=records.get(key);
   if(!current?.nameIv.every((byte,i)=>byte===revision[i]))throw Error('File changed.');
   signal?.throwIfAborted();
   if((current.draft?.id??null)!==draftId)throw Error('Draft changed.');
   records.set(key,row);
  },
  async writeDraft(vaultId,id,keyId,draft,revision,draftId,signal){
   const current=records.get(vaultId+id);
   signal?.throwIfAborted();
   if(current?.keyId!==keyId||!current.nameIv.every((byte,i)=>byte===revision[i]))throw Error('File changed.');
   if((current.draft?.id??null)!==draftId)throw Error('Draft changed.');
   if(draft)current.draft=draft;
   else delete current.draft;
  },
  async remove(vaultId,id){records.delete(vaultId+id);},
 };
 const snapshot=()=>({unlocked:vault.unlocked,vaultId:vault.record?.id,revision:vault.record?.revision,items:vault.data?.items||[]});
 const access={
  snapshot,
  async assertCurrent(expected){
   const state=snapshot();
   if(!state.unlocked||state.vaultId!==expected.vaultId||state.revision!==expected.revision)throw Error('Vault changed.');
  },
  async replaceItems(items,state){
   await access.assertCurrent(state);
   vault.data.items=items;
   await vault.save();
  },
 };
 let releaseOpen;
 const service=()=>createLocalFileStore(access,{storage,async operate(op,input){
  if(op==='open'&&releaseOpen)await releaseOpen.promise;
  return operate(op,input);
 }});
 const store=service(),file=new File(['synthetic local content'],'fixture-secret-name.txt');
 assert.deepEqual(await store.list(),[]);
 await store.add(file);
 const emptyId=await store.add(new File([],'empty.md',{type:'text/plain'}));
 const empty=await store.openEditor(emptyId);
 assert.equal(empty.name,'empty.md');
 assert.equal(empty.plain.length,0);
 assert.equal(empty.draft,null);
 assert.equal(vault.data.items.length,1);
 const backup=structuredClone(vault.record);
 assert(!JSON.stringify(backup).includes(vault.data.items[0].seed));
 const known=await store.list();
 const {id}=known.find(row=>row.name===file.name);
 const before=await storage.read(backup.id,id);
 assert(before.fileBox instanceof Blob);
 assert(!JSON.stringify(before).includes(file.name));
 assert(!new TextDecoder().decode(await before.fileBox.arrayBuffer()).includes('synthetic local content'));
 releaseOpen=Promise.withResolvers();
 const pending=store.open(id);
 await new Promise(resolve=>setImmediate(resolve));
 vault.lock();
 releaseOpen.resolve();
 await assert.rejects(pending,/Vault changed/);
 releaseOpen=null;
 await assert.rejects(store.list(),/Unlock/);
 vault=new Vault();
 await vault.create(wrapper,secret);
 assert.deepEqual(await service().list(),[]);
 await vault.unlock(backup,wrapper.id,secret);
 const restored=service();
 assert.deepEqual(await restored.list(),known);
 const original=await restored.open(id);
 assert.equal(new TextDecoder().decode(original.plain),'synthetic local content');
 const updated='saved edit with a longer payload';
 const newRevision=await restored.replace(id,original.name,new TextEncoder().encode(updated),original.revision);
 assert.notDeepEqual(newRevision,original.revision);
 await assert.rejects(restored.replace(id,original.name,Uint8Array.of(99),original.revision),/File changed/);
 const fresh=await restored.open(id);
 assert.equal(fresh.name,original.name);
 assert.equal(new TextDecoder().decode(fresh.plain),updated);
 assert.deepEqual(fresh.revision,newRevision);
 assert.notDeepEqual((await storage.read(backup.id,id)).nameBox,before.nameBox);
 assert.equal((await restored.list()).length,2);

 const encode=text=>new TextEncoder().encode(text),decode=data=>new TextDecoder().decode(data);
 const unsaved='Draft heading and unsaved text';
 const editor=await restored.openEditor(id);
 assert.equal(editor.draft,null);
 const draftId=await restored.saveDraft(id,encode(unsaved),editor.revision,editor.draftId);
 const row=await storage.read(backup.id,id);
 assert.notEqual(row.draft.id,id);
 assert(!decode(await row.draft.fileBox.arrayBuffer()).includes(unsaved));
 assert.equal(decode((await restored.open(id)).plain),updated);
 await assert.rejects(restored.saveDraft(id,encode('stale editor'),editor.revision,null),/Draft changed/);
 await assert.rejects(restored.replace(id,editor.name,encode('stale save'),editor.revision),/Draft changed/);
 const otherRow=await storage.read(backup.id,emptyId);
 otherRow.draft=row.draft;
 await assert.rejects(restored.openEditor(emptyId),/does not match this file/);
 delete otherRow.draft;
 vault.lock();
 await assert.rejects(restored.openEditor(id),/Unlock/);
 await assert.rejects(restored.saveDraft(id,encode('locked edit'),editor.revision,draftId),/Unlock/);
 const savedVault=structuredClone(backup);
 await vault.unlock(savedVault,wrapper.id,secret);
 const reopened=await service().openEditor(id);
 assert.equal(decode(reopened.plain),updated);
 assert.equal(decode(reopened.draft),unsaved);
 assert.equal(reopened.draftId,draftId);
 await restored.saveDraft(id,null,reopened.revision,reopened.draftId);
 assert.equal((await restored.openEditor(id)).draft,null);
 const nextDraft=await restored.saveDraft(id,encode(unsaved),reopened.revision,null);
 await restored.replace(id,reopened.name,encode(unsaved),reopened.revision,undefined,nextDraft);
 assert.equal((await restored.openEditor(id)).draft,null);
 assert.equal(decode((await restored.open(id)).plain),unsaved);

 await restored.remove(id);
 await assert.rejects(restored.replace(id,fresh.name,Uint8Array.of(99),fresh.revision),/File changed/);
 assert.equal((await restored.list()).length,1);
 vault.lock();
});
