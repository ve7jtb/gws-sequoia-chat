// File transport is deliberately separate from the authenticator-encrypted
// vault backup. Its payload is the standard OpenPGP packet produced by WASM;
// Google receives neither the original files nor any private-key material.
import {maxIndexBytes,maxEncryptedFileBytes} from './local-files/drive-backup.js';
import {DRIVE_SCOPE} from './backup-drive.js';
import {bytes64,b64,LIMIT} from './message-mime.js';
export {DRIVE_SCOPE};
const BASE='https://www.googleapis.com';
function id(value){if(typeof value!=='string'||! /^[A-Za-z0-9_-]{1,200}$/.test(value))throw Error('Invalid Drive file ID');return value;}
export function encryptedPacket(encoded){
 if(typeof encoded!=='string'||encoded.length>Math.ceil(LIMIT/3)*4)throw Error('Invalid encrypted packet size');
 const raw=bytes64(encoded);
 // This is only a transport framing check, NOT signature verification. The
 // recipient worker parses all packets, authenticates encryption and verifies
 // the signer against the explicitly selected trusted certificate on opening.
 const tag=raw[0]&64?raw[0]&63:(raw[0]>>2)&15;
 if(typeof encoded!=='string'||encoded.length>Math.ceil(LIMIT/3)*4||b64(raw)!==encoded||raw.length<4||raw.length>LIMIT||!(raw[0]&128)||tag!==1)throw Error('Expected bounded public-key encrypted OpenPGP packet');
 return raw;
}
export function createDriveFiles({fetcher=fetch,clock=()=>Date.now(),gate=()=>{}}={}){
 let token='',expires=0,epoch=0;const active=new Set();
 function clear(){epoch++;token='';expires=0;for(const c of active)c.abort();active.clear();}
 function connect(session){clear();gate();if(!session?.scope?.split(' ').includes(DRIVE_SCOPE)||typeof session.token!=='string'||!session.token||!Number.isFinite(session.expiresIn)||session.expiresIn<=0)throw Error('drive.file permission required');token=session.token;expires=clock()+session.expiresIn*1000;}
 const isConnected=()=>!!token&&clock()<expires;
 function assertConnected(){
  gate();if(!isConnected()){clear();throw Error('Sign in to Google from the workspace to use Drive');}
 }
 async function request(path,{json=true,limit=LIMIT,location=false,signal,...options}={}){
  assertConnected();
  signal?.throwIfAborted();
  const generation=epoch,controller=new AbortController();active.add(controller);
  const abort=()=>controller.abort();
  signal?.addEventListener('abort',abort,{once:true});
  const current=()=>{signal?.throwIfAborted();gate();if(generation!==epoch||clock()>=expires)throw Error('Drive session changed or expired');};
  const timer=setTimeout(()=>controller.abort(),60000);
  try{
   // Fixed API origin, no redirects, and bounded streaming prevent a Drive
   // file/metadata response from supplying a bearer-token destination or an
   // unbounded allocation. No failed request is automatically retried.
   const response=await fetcher(BASE+path,{...options,signal:controller.signal,redirect:'error',cache:'no-store',headers:{...options.headers,Authorization:'Bearer '+token}});current();
   if(!response.ok)throw Error('Drive HTTP '+response.status+'; no automatic retry');
   if(location){
    const uri=response.headers.get('Location');await response.body?.cancel();
    if(!uri)throw Error('Drive did not expose the resumable upload URL.');
    const target=new URL(uri);
    if(target.origin!==BASE||target.pathname!=='/upload/drive/v3/files'||target.username||target.password||
       !target.searchParams.get('upload_id')||target.search.length>4096)
     throw Error('Unrecognized Drive upload session.');
    return target.pathname+target.search;
   }
   const reader=response.body.getReader(),parts=[];let size=0;
   try{for(;;){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>limit)throw Error('Drive response exceeds the size limit');parts.push(value);current();}}finally{await reader.cancel();}
   current();const data=new Uint8Array(size);let offset=0;for(const part of parts){data.set(part,offset);offset+=part.length;}
   return json?JSON.parse(new TextDecoder().decode(data)):data;
  }finally{clearTimeout(timer);signal?.removeEventListener('abort',abort);active.delete(controller);}
 }
 const octet='application/octet-stream';
 const folderMime='application/vnd.google-apps.folder';
 const folderTag='sequoiaLocalBackup';
 const indexTag='sequoiaLocalIndex';
 const fileTag='sequoiaLocalFile';
 const backupId=value=>{
  if(typeof value!=='string'||! /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value))throw Error('Invalid backup ID.');
  return value;
 };
 async function uploadBackup(metadata,data,limit,signal){
  if(!(data instanceof Uint8Array)||data.length>limit||(!data.length&&metadata.appProperties?.sequoiaTransfer!=='1'))throw Error('Encrypted backup object exceeds its limit.');
  if(data.length<=5*1024*1024){
   const boundary='sequoia_'+crypto.randomUUID();
   const body=new Blob(['--'+boundary+'\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n'+JSON.stringify(metadata)+
     '\r\n--'+boundary+'\r\nContent-Type: '+octet+'\r\n\r\n',data,'\r\n--'+boundary+'--\r\n']);
   return id((await request('/upload/drive/v3/files?uploadType=multipart&fields=id',{
    method:'POST',headers:{'Content-Type':'multipart/related; boundary='+boundary},body,signal,
   })).id);
  }
  const target=await request('/upload/drive/v3/files?uploadType=resumable&fields=id',{
   method:'POST',headers:{'Content-Type':'application/json; charset=UTF-8','X-Upload-Content-Type':octet,'X-Upload-Content-Length':String(data.length)},
   body:JSON.stringify(metadata),signal,location:true,
  });
  return id((await request(target,{method:'PUT',headers:{'Content-Type':octet,'Content-Range':'bytes 0-'+(data.length-1)+'/'+data.length},body:data,signal})).id);
 }
 async function metadata(file,signal){
  const key=id(file);
  const meta=await request('/drive/v3/files/'+key+'?fields=id,parents,appProperties,size,trashed,mimeType',{signal});
  if(meta.id!==key||meta.trashed||meta.mimeType!==octet||!/^\d+$/.test(String(meta.size))||
     !Array.isArray(meta.parents)||meta.parents.length!==1)throw Error('Unexpected Drive backup file metadata.');
  id(meta.parents[0]);
  return meta;
 }
 return {connect,clear,isConnected,assertConnected,
  async browseFolder(parent,page,signal){
   const query=new URLSearchParams({q:"trashed=false and '"+id(parent)+"' in parents",
    fields:'nextPageToken,files(id,name,size,mimeType)',pageSize:'100',orderBy:'folder,name',pageToken:page||''});
   const result=await request('/drive/v3/files?'+query,{signal});
   return {entries:result.files.map(file=>({id:id(file.id),name:file.name,directory:file.mimeType===folderMime,
    unavailable:file.mimeType.startsWith('application/vnd.google-apps.')&&file.mimeType!==folderMime,size:Number(file.size||0)})),next:result.nextPageToken};
  },
  readFile(file,signal){return request('/drive/v3/files/'+id(file)+'?alt=media',{json:false,limit:16*1024*1024,signal});},
  writeFile(parent,name,data,encrypted,signal){
   const metadata={name,parents:[id(parent)],mimeType:encrypted?'application/pgp-encrypted':octet,
    appProperties:{sequoiaTransfer:'1',...(encrypted?{sequoiaOpenPgp:'1'}:{})}};
   return uploadBackup(metadata,data,16*1024*1024,signal);
  },
  async listFileBackups(page='',signal){
   if(typeof page!=='string'||page.length>4096)throw Error('Invalid Drive page token.');
   const q=new URLSearchParams({q:"trashed=false and appProperties has { key='"+indexTag+"' and value='1' }",fields:'files(id,modifiedTime),nextPageToken',pageSize:'100',pageToken:page,orderBy:'modifiedTime desc'});
   return request('/drive/v3/files?'+q,{signal});
  },
  async createFileBackupFolder(backup,signal){
   const key=backupId(backup);
   const body=JSON.stringify({name:'Local files backup '+key,mimeType:folderMime,appProperties:{[folderTag]:'1',backupId:key}});
   return id((await request('/drive/v3/files?fields=id',{method:'POST',headers:{'Content-Type':'application/json'},body,signal})).id);
  },
  uploadFileBackup(folder,backup,file,cipher,signal){
   return uploadBackup({name:'file-'+backupId(file)+'.enc',mimeType:octet,parents:[id(folder)],
    appProperties:{[fileTag]:'1',backupId:backupId(backup)}},cipher,maxEncryptedFileBytes,signal);
  },
  uploadFileBackupIndex(folder,backup,index,signal){
   return uploadBackup({name:'index.enc',mimeType:octet,parents:[id(folder)],
    appProperties:{[indexTag]:'1',backupId:backupId(backup)}},index,maxIndexBytes,signal);
  },
  async downloadFileBackupIndex(file,signal){
   const meta=await metadata(file,signal);
   const backup=backupId(meta.appProperties?.backupId);
   if(meta.appProperties?.[indexTag]!=='1'||Number(meta.size)>maxIndexBytes)throw Error('Not an app-created Local files index.');
   const value=await request('/drive/v3/files/'+meta.id+'?alt=media',{limit:maxIndexBytes,signal});
   if(value?.header?.backupId!==backup)throw Error('Drive index backup ID mismatch.');
   return {value,folderId:meta.parents[0]};
  },
  async downloadFileBackup(folder,backup,file,expectedBytes,signal){
   const meta=await metadata(file,signal);
   if(meta.parents[0]!==id(folder)||meta.appProperties?.[fileTag]!=='1'||meta.appProperties?.backupId!==backupId(backup)||
      !Number.isSafeInteger(expectedBytes)||expectedBytes<16||expectedBytes>maxEncryptedFileBytes||Number(meta.size)!==expectedBytes)
    throw Error('Drive file does not match the signed backup.');
   return request('/drive/v3/files/'+meta.id+'?alt=media',{limit:expectedBytes,json:false,signal});
  },
  async list(page=''){
   if(typeof page!=='string'||page.length>4096)throw Error('Invalid Drive page token');
   const q=new URLSearchParams({q:"trashed=false and appProperties has { key='sequoiaOpenPgp' and value='1' }",fields:'files(id,name,modifiedTime,size),nextPageToken',pageSize:'100',pageToken:page,orderBy:'modifiedTime desc'});
   return request('/drive/v3/files?'+q);
  },
  async upload(cipher,signal){
   const raw=encryptedPacket(cipher),boundary='sequoia_'+crypto.randomUUID();
   // Neutral names keep original attachment names and the protected subject
   // inside encryption. Create only: existing files/sharing are never modified.
   const metadata={name:'encrypted-'+crypto.randomUUID()+'.pgp',mimeType:'application/pgp-encrypted',appProperties:{sequoiaOpenPgp:'1'}};
   const body=new Blob(['--'+boundary+'\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n'+JSON.stringify(metadata)+'\r\n--'+boundary+'\r\nContent-Type: application/pgp-encrypted\r\n\r\n',raw,'\r\n--'+boundary+'--\r\n']);
   return request('/upload/drive/v3/files?uploadType=multipart&fields=id,name',{method:'POST',headers:{'Content-Type':'multipart/related; boundary='+boundary},body,signal});
  },
  async download(file){
   // Check the marker before downloading. A local file ID alone cannot cause
   // arbitrary user files to be treated as one of this feature's encrypted files.
   const key=id(file),meta=await request('/drive/v3/files/'+key+'?fields=id,appProperties,size');
   if(meta.id!==key||meta.appProperties?.sequoiaOpenPgp!=='1'||! /^\d+$/.test(String(meta.size))||Number(meta.size)>LIMIT)throw Error('Not an app-created OpenPGP file within the preview limit');
   const cipher=b64(await request('/drive/v3/files/'+key+'?alt=media',{json:false}));encryptedPacket(cipher);return cipher;
  }
 };
}
