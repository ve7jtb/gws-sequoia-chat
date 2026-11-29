import {b64} from '../message-mime.js';

export const maxAttachments=10;
export const attachmentBytes=131072;
const filename=name=>typeof name==='string'&&name.length>0&&name.length<=150&&!/[\x00-\x1f\x7f/\\]/.test(name);

export function checkAttachments(entries){
 if(entries.length>maxAttachments||entries.reduce((sum,file)=>sum+file.size,0)>attachmentBytes)
  throw Error('Maximum 10 attachments and 128 KiB total.');
 if(entries.some(file=>!filename(file.name)))throw Error('Attachment names must be valid and at most 150 characters.');
}

export async function readAttachments(files,localFiles,store,signal){
 checkAttachments([...files,...localFiles]);
 const result=[];
 for(const file of files){
  signal.throwIfAborted();
  const bytes=new Uint8Array(await file.arrayBuffer());
  try{
   signal.throwIfAborted();
   result.push({name:file.name,data:b64(bytes)});
  }finally{bytes.fill(0);}
 }
 for(const file of localFiles){
  signal.throwIfAborted();
  const {name,plain}=await store.open(file.id,signal);
  try{
   signal.throwIfAborted();
   // Check the current saved file against the selection before handing it to MIME.
   if(name!==file.name||plain.length!==file.size)throw Error('A selected Local file changed. Select it again.');
   result.push({name,data:b64(plain)});
  }finally{plain.fill(0);}
 }
 return result;
}
