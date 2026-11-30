import {maxBytes} from './storage.js';
import {safeName} from './transfer.js';

export function vaultLocation(store){
 return {label:'Vault',vault:true,async list(signal){return (await store.list(signal)).filter(row=>!row.unreadable);},
  async read(row,signal){const file=await store.open(row.id,signal);
   if(file.name!==row.name){file.plain.fill(0);throw Error('File changed. Refresh the pane.');}return file.plain;},
  write:(name,bytes,encrypted,signal)=>store.add(new File([bytes],name),signal)};
}

export function driveLocation(getDrive,parent='root',label='My Drive'){
 return {label,drive:true,root:parent==='root',async list(signal){
  const drive=await getDrive(),files=[],seen=new Set();let page='';
  do{signal.throwIfAborted();const result=await drive.browseFolder(parent,page,signal);
   files.push(...result.entries);page=result.next||'';
   if(seen.has(page)||files.length>10000)throw Error('Drive folder listing exceeds its limit.');
   seen.add(page);
  }while(page);
  return files;
 },child:row=>driveLocation(getDrive,row.id,row.name),
 async read(row,signal){return (await getDrive()).readFile(row.id,signal);},
 async write(name,data,encrypted,signal){return (await getDrive()).writeFile(parent,name,data,encrypted,signal);}};
}

export function localLocation(handle){
 return {label:handle.name,async list(signal){
  const rows=[];
  for await(const item of handle.values()){
   signal.throwIfAborted();rows.push({name:item.name,handle:item,directory:item.kind==='directory'});
   if(rows.length>10000)throw Error('Local folder listing exceeds its limit.');
  }
  return rows;
 },child:row=>localLocation(row.handle),async read(row,signal){
  const file=await row.handle.getFile();signal.throwIfAborted();
  if(file.size>maxBytes)throw Error('Choose a file up to 16 MiB.');
  return new Uint8Array(await file.arrayBuffer());
 },async write(name,data,encrypted,signal){
  safeName(name);
  try{await handle.getFileHandle(name);throw Error('A file with that name already exists. Choose another folder.');}
  catch(error){if(error.name!=='NotFoundError')throw error;}
  signal.throwIfAborted();
  const file=await handle.getFileHandle(name,{create:true}),writer=await file.createWritable();
  try{signal.throwIfAborted();await writer.write(data);signal.throwIfAborted();await writer.close();}
  catch(error){await writer.abort().catch(()=>{});throw error;}
 }};
}

export function sftpLocation(session,directory='.',label=session.label){
 let path;
 return {label, get destination(){return session.label+' · '+(path||directory);},
  async list(signal){
  const result=await session.transfer('browse',{directory},signal);
  path=result.directory;return result.entries;
 },child:row=>sftpLocation(session,path.replace(/\/$/,'')+'/'+safeName(row.name),row.name),
 read:(row,signal)=>session.transfer('get',{directory:path,name:safeName(row.name)},signal),
 write:(name,bytes,encrypted,signal)=>session.transfer('put',{directory:path,name:safeName(name),bytes},signal)};
}
