import test from 'node:test';
import assert from 'node:assert/strict';
import {copyEntry,recipientsFor} from '../app/local-files/transfer.js';
import {vaultLocation,sftpLocation,localLocation,driveLocation} from '../app/local-files/locations.js';
const key=(id,version=6)=>({email:id+'@example.invalid',certificate:id,fingerprint:id,version,recipientKey:id});
const signal=new AbortController().signal;
test('self includes distinct eligible keys, reports incompatible profiles and adds only selected peers',()=>{
 const a=key('a'),b=key('b'),c=key('c'),v5=key('v5',5);
 const own=[a,{...a,id:'offline'},b,v5];
 assert.deepEqual(recipientsFor(a,own).rows,[a,b]);
 assert.deepEqual(recipientsFor(a,own,[c]).rows,[a,b,c]);
 assert.deepEqual(recipientsFor(a,own).excluded,[v5]);
 assert.deepEqual(recipientsFor(v5,own).rows,[v5]);
 assert.throws(()=>recipientsFor(a,own,[v5]));
});
test('copy original, encrypt and verify use distinct operations and clear read buffers',async()=>{
 for(const mode of ['original','self','others','verify']){
  const bytes=Uint8Array.of(0,255),calls=[];
  await copyEntry({source:{read:()=>bytes},target:{vault:mode==='verify',write:(n,b)=>calls.push([n,...b])},entry:{name:'test.pgp',size:2},choice:{mode},signal,
   verify:async f=>calls.push(['verify',...new Uint8Array(await f.arrayBuffer())]),encrypt:()=>Uint8Array.of(99)});
  assert.deepEqual(calls,[mode==='original'?['test.pgp',0,255]:mode==='verify'?['verify',0,255]:['test.pgp.pgp',99]]);
  assert.deepEqual([...bytes],[0,0]);
 }
});
test('lock during read prevents destination write; traversal never reads source',async()=>{
 const controller=new AbortController(),source={read:()=>{controller.abort();return Uint8Array.of(1);}};
 for(const name of ['file','../escape'])await assert.rejects(copyEntry({source,target:{write:()=>assert.fail()},entry:{name},choice:{mode:'original'},signal:controller.signal}));
});
test('Drive pages through selected parent, SFTP writes into canonical directory and vault imports the exact bytes',async()=>{
 const seen=[],bytes=Uint8Array.of(0,255),transport={browseFolder:async(p,t)=>{seen.push([p,t]);return t?{entries:[]}:{entries:[{id:'dir',directory:true,name:'Folder'}],next:'next'};},readFile:()=>bytes.slice()};
 const drive=driveLocation(()=>transport);const [folder]=await drive.list(signal);await drive.child(folder).list(signal);
 assert.deepEqual(seen,[['root',''],['root','next'],['dir',''],['dir','next']]);
 const ssh=sftpLocation({label:'host',transfer:(op,args)=>{if(op==='browse')return {entries:[],directory:'/home/test'};if(op==='get')return bytes.slice();assert.equal(args.directory,'/home/test');assert.deepEqual(args.bytes,bytes);}});
 await ssh.list(signal);
 await copyEntry({source:drive,target:ssh,entry:{name:'file',id:'id'},choice:{mode:'original'},signal});
 let file;const vault=vaultLocation({add:f=>file=f});
 await copyEntry({source:ssh,target:vault,entry:{name:'file'},choice:{mode:'original'},signal});
 assert.deepEqual(new Uint8Array(await file.arrayBuffer()),bytes);
});
test('local destination refuses an existing file before opening a writer',async()=>{
 const location=localLocation({getFileHandle:async()=>({createWritable:()=>assert.fail()})});
 await assert.rejects(location.write('existing',new Uint8Array(),false,signal),/already exists/);
});
