import {createDriveFiles} from './drive-files.js';
import {createBackupDrive} from './backup-drive.js';
import {createSession} from './google-session.js';
import {b64,bytes64,envelope,LIMIT} from './message-mime.js';
const GMAIL='https://gmail.googleapis.com',CHAT='https://chat.googleapis.com';
const routes=new Set(['chat-mail-connect','chat-mail-list','chat-mail-read','chat-mail-open','chat-mail-prepare','chat-drive-prepare','chat-prepare','chat-mail-send','chat-spaces','chat-messages','chat-open','chat-send']);
const query=o=>new URLSearchParams(Object.entries(o).filter(([,v])=>v!=='')).toString();
function resource(value,kind){const re=kind==='space'?/^spaces\/[A-Za-z0-9_-]+$/:/^spaces\/[A-Za-z0-9_-]+\/messages\/[A-Za-z0-9_.~-]+$/;if(typeof value!=='string'||!re.test(value))throw Error('Invalid Chat resource');return value;}
function mailId(value){if(typeof value!=='string'||! /^[a-fA-F0-9]{1,64}$/.test(value))throw Error('Invalid Gmail message');return value;}
export function mediaPath(value){if(typeof value!=='string'||value.length>4096||! /^[A-Za-z0-9_./=-]+$/.test(value)||value.split('/').some(s=>s==='.'||s==='..'))throw Error('Unsafe Chat media reference');return '/v1/media/'+value.split('/').map(encodeURIComponent).join('/')+'?alt=media';}
function chatFailureDetail(error){
 // Fetch intentionally hides the HTTP status when CORS blocks a response.
 // Name that uncertainty without claiming the POST failed at Google's server.
 // Do not include arbitrary response bodies, URLs, headers, or bearer tokens
 // in an error shown in the UI; retain only our fixed HTTP status diagnostic.
 const status=typeof error?.message==='string'&&error.message.match(/^Google API HTTP ([0-9]{3})\./);
 if(status)return 'Google API HTTP '+status[1]+'.';
 if(error?.name==='TypeError')return 'The browser could not read the response (network failure or browser policy, including CORS).';
 if(error?.name==='AbortError')return 'The request was cancelled or timed out.';
 return 'The request or response validation did not complete.';
}
async function chatSendStage(label,outcome,operation){
 // Wrapping each awaited stage, including response validation, distinguishes
 // an attachment upload from a visible message creation. This is diagnostic
 // only: no retry, transport fallback, or fresh review is created on failure.
 try{return await operation();}
 catch(error){throw Error('Chat '+label+' failed. '+outcome+' No automatic retry. '+chatFailureDetail(error));}
}
export function createTransport(session){
 let running=false;
 async function conversation(space,account){
  const name=resource(space.name,'space');
  if(space.displayName||space.spaceType!=='DIRECT_MESSAGE')return {name,title:space.displayName||name};
  // Space IDs remain the routing keys. Membership information affects only the label.
  const fields='nextPageToken,memberships(member(displayName,email))';
  let response;
  try{
   response=await session.request(CHAT,'/v1/'+name+'/members?'+query({pageSize:100,fields}));
  }catch(error){
   // A hidden/deleted DM or a membership quota limit must not hide other spaces.
   // Let authentication and session invalidation errors propagate to the caller.
   if(/^Google API HTTP (403|404|429)\./.test(error.message))return {name,title:name};
   throw error;
  }
  const members=(response.memberships||[]).map(row=>row.member||{});
  if(response.nextPageToken||members.length!==2)return {name,title:name};
  const self=members.findIndex(member=>member.email?.toLowerCase()===account.toLowerCase());
  if(self===-1)return {name,title:name};
  const peer=members[1-self];
  return {name,title:peer.displayName?.trim()||peer.email||name};
 }
 async function raw(message){const r=await session.request(GMAIL,'/gmail/v1/users/me/messages/'+mailId(message)+'?format=raw');if(typeof r.raw!=='string'||r.raw.length>400000)throw Error('Message exceeds preview limit');const bytes=bytes64(r.raw.replace(/-/g,'+').replace(/_/g,'/'));if(bytes.length>LIMIT)throw Error('Message exceeds preview limit');return {raw:b64(bytes)};}
 async function download(message,wanted){const matches=(message.attachment||[]).filter(a=>a.contentName===wanted);if(matches.length!==1)throw Error('Expected one '+wanted);const ref=matches[0].attachmentDataRef?.resourceName;mediaPath(ref);return session.media({op:'google-chat-download',resource:ref});}
 async function upload(space,filename,data){
  const bytes=bytes64(data);if(!bytes.length||bytes.length>LIMIT)throw Error('Attachment limit');
  // Upload/download use only the typed extension media broker because Google's
  // attachment response is not readable through direct IWA CORS. Do not retry
  // with a different transport: a failed upload may already exist at Google.
  const result=await session.media({op:'google-chat-upload',space:resource(space,'space'),filename,data});
  const ref=result?.attachmentDataRef;if(!ref||!['attachmentUploadToken','resourceName'].some(k=>typeof ref[k]==='string'&&ref[k].length>0&&ref[k].length<=65536))throw Error('Missing uploaded attachment reference');
  return {attachmentDataRef:Object.fromEntries(['attachmentUploadToken','resourceName'].filter(k=>typeof ref[k]==='string').map(k=>[k,ref[k]]))};
 }
 async function perform(op,d,native,context){
  const assertAccount=()=>context.assertAccount?.();assertAccount();
  // Preparation is entirely local: the selected restored identity binds the sender,
  // IWA trust binds the recipient, and the vault gates the private operation.
  // Requiring OAuth here would prevent explicit offline encrypted-file export.
  if(op==='chat-mail-prepare'||op==='chat-drive-prepare'||op==='chat-prepare'){
   const service=op==='chat-drive-prepare'?'Drive':op==='chat-mail-prepare'?'Gmail':'Chat';
   const space=service==='Chat'?resource(d.space,'space'):service;
   // Resolve current recipient trust and own-identity revision independently.
   // The browser supplies a public identity binding; native preparation checks
   // its live signed card bundle and derives supported slots itself.
   const contact=await context.certificateStore.trustedContact(d.contact);
   const identity=await context.identitySelection.get(d.identity,context.account);
   assertAccount();
   if(identity.provider==='software'&&!context.identityRequest)throw Error('Software identity dispatcher is unavailable; no native fallback.');
   const request=context.identityRequest?context.identityRequest(identity):native;
   const own=await request('chat-selected-signing-material',{identity:context.identitySelection.nativeBinding(identity)});
   await context.identitySelection.validateMaterial(own,identity,'signing');
   assertAccount();
   return context.composeReviews.prepare(own,contact,{account:context.account,subject:d.subject,service,space,identity,encryptToSelf:d.encryptToSelf,compatibilityConfirmed:d.compatibilityConfirmed===true});
  }
  // Every network operation still checks the authenticated Google account
  // before reading data or consuming a send review. Offline preparation does
  // not authorize an upload, restore a token, or bypass this send-time check.
  await session.profile(context.account);
  assertAccount();
  if(op==='chat-mail-connect')return {account:context.account};
  if(op==='chat-mail-list'){
   if(d.query.length>1024||d.page.length>4096)throw Error('Search/page limit');
   const r=await session.request(GMAIL,'/gmail/v1/users/me/messages?'+query({maxResults:10,labelIds:'INBOX',q:d.query,pageToken:d.page})),messages=[];
   for(const m of r.messages||[]){
    // Metadata gives an accurate list even for messages above the preview cap.
    const meta=await session.request(GMAIL,'/gmail/v1/users/me/messages/'+mailId(m.id)+'?format=full');
    const headers=meta.payload?.headers||[],header=n=>headers.find(h=>h.name.toLowerCase()===n)?.value||'';
    let encrypted=false;
    const ct=meta.payload?.mimeType;
    if(['multipart/encrypted','multipart/mixed'].includes(ct)&&meta.sizeEstimate<=LIMIT){
     try{const packet=await raw(m.id);encrypted=envelope(bytes64(packet.raw)).kind==='encrypted';}
     catch(e){if(e.message.startsWith('Google')||e.message.startsWith('Sign in'))throw e;}
    }
    messages.push({name:m.id,text:(header('from')+' — '+header('subject')).slice(0,2000),time:header('date').slice(0,200),encrypted});
   }return {messages,next:r.nextPageToken||''};
  }
  if(op==='chat-mail-read'||op==='chat-mail-open')return raw(d.message);
  if(op==='chat-spaces'){
   const r=await session.request(CHAT,'/v1/spaces?'+query({pageSize:50,pageToken:d.page}));
   const rows=r.spaces||[],spaces=[];
   // Preserve Google's ordering and bound simultaneous requests on large DM lists.
   for(let i=0;i<rows.length;i+=4){
    assertAccount();
    spaces.push(...await Promise.all(rows.slice(i,i+4).map(row=>conversation(row,context.account))));
   }
   assertAccount();
   return {spaces,next:r.nextPageToken||''};
  }
  if(op==='chat-messages'){const r=await session.request(CHAT,'/v1/'+resource(d.space,'space')+'/messages?'+query({pageSize:20,pageToken:d.page,orderBy:'createTime desc'}));return {messages:(r.messages||[]).map(m=>({name:resource(m.name,'message'),text:(m.text||'').slice(0,2000),time:m.createTime||'',encrypted:(m.attachment||[]).some(a=>a.contentName==='message.pgp')})),next:r.nextPageToken||''};}
  if(op==='chat-open'){
   const name=resource(d.message,'message'),m=await session.request(CHAT,'/v1/'+name);let certMessage=m;
   if(!(m.attachment||[]).some(a=>a.contentName==='pq-mail-sender-key.pgp')){
    const links=[...(m.text||'').matchAll(/(?:^|\s)Certificate message:\s*(\S+)/g)];if(links.length!==1)throw Error('Missing certificate link');
    const linked=resource(links[0][1],'message');if(linked===name||linked.split('/messages/')[0]!==name.split('/messages/')[0])throw Error('Certificate link leaves conversation');
    certMessage=await session.request(CHAT,'/v1/'+linked);if(!m.sender?.name||certMessage.sender?.name!==m.sender.name)throw Error('Certificate message sender differs');
   }
   // Match the attached certificate against the selected trust entry or
   // explicitly selected own identity before downloading the encrypted bundle.
   const own=!!d.ownIdentity;
   const signer=own?await context.identitySelection.get(d.ownIdentity,context.account):await context.certificateStore.trustedContact(d.contact);
   const certificate=await download(certMessage,'pq-mail-sender-key.pgp');
   const info=await context.certificateStore.preview(b64(certificate));
   if(signer.fingerprint!==info.fingerprint)throw Error('Attached certificate does not match the selected signer');
   const cipher=b64(await download(m,'message.pgp'));
   if(own)await context.identitySelection.assert(signer);
   else await context.certificateStore.assertContact(signer);
   return {encrypted:true,cipher};
  }
  if(op==='chat-mail-send'||op==='chat-send'){
   if(d.confirmed!==true)throw Error('Explicit send confirmation required');
   const outgoing=await context.composeReviews.take(d.review,op==='chat-mail-send'?'Gmail':'Chat',d.confirmed,context.account);
   // A settings event may be queued behind a fulfilled promise. Read the IWA
   // account revision again immediately before each irreversible network stage;
   // consuming an old review must never authorize a send under a new account.
   assertAccount();
   if(op==='chat-mail-send'){const r=await session.request(GMAIL,'/gmail/v1/users/me/messages/send',{method:'POST',body:JSON.stringify({raw:outgoing.raw.replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')})});return {sent:r.id};}
   const space=resource(outgoing.space,'space');
   // The consumed review remains consumed even if the browser cannot read an
   // upload response. Google may already have stored that attachment; a failed
   // fetch is not evidence that the server rejected or never received a POST.
   const uploadOutcome='The upload may have reached Google; no Chat message creation was attempted.';
   const bundle=await chatSendStage('encrypted-bundle upload',uploadOutcome,()=>{assertAccount();return upload(space,'message.pgp',outgoing.cipher);});
   const certificate=await chatSendStage('public-certificate upload',uploadOutcome,()=>{assertAccount();return upload(space,'pq-mail-sender-key.pgp',outgoing.certificate);});
   const send=body=>{assertAccount();return session.request(CHAT,'/v1/'+space+'/messages?requestId='+crypto.randomUUID(),{method:'POST',body:JSON.stringify(body)});};
   const certName=await chatSendStage('public-certificate message creation',
    'Certificate delivery is uncertain; encrypted-bundle message creation was not attempted. Inspect the conversation before another send.',async()=>{
     const first=await send({text:'PQ Mail public OpenPGP certificate. Verify its fingerprint independently.',attachment:[certificate]});
     const name=resource(first?.name,'message');if(!name.startsWith(space+'/messages/'))throw Error('Unexpected certificate destination');return name;
    });
   return chatSendStage('encrypted-bundle message creation',
    'Certificate message was sent ('+certName+'); encrypted-bundle delivery is uncertain. Inspect the conversation before another send.',async()=>{
     const result=await send({text:'PQ Mail signed OpenPGP bundle.\nCertificate message: '+certName,attachment:[bundle]});
     // An unexpected/malformed successful response is still an uncertain send,
     // never permission to retry or a reason to show a false success resource.
     const name=resource(result?.name,'message');if(!name.startsWith(space+'/messages/'))throw Error('Unexpected encrypted-bundle destination');return {sent:name};
    });
  }
  throw Error('Unsupported browser transport operation');
 }
 return {handles:op=>routes.has(op),login:expected=>session.login(expected),clear:()=>session.clear(),async call(...args){if(running)throw Error('A Google operation is already running.');running=true;try{return await perform(...args);}finally{running=false;}}};
}
if(typeof window!=='undefined'){
 const notify=account=>window.dispatchEvent(new CustomEvent('iwa-google-account',{detail:account}));
 const drive=createDriveFiles({gate:()=>window.vaultGate()});
 const backupDrive=createBackupDrive();
 const session=createSession({
  onVerified:(grant,account)=>{drive.connect(grant);backupDrive.connect(grant);notify(account);},
  onClear:()=>{drive.clear();backupDrive.disconnect();notify('');}
 });
 const transport=createTransport(session);
 window.googleTransport={...transport,drive,backupDrive};
 window.addEventListener('iwa-vault-locked',()=>transport.clear());window.addEventListener('pagehide',()=>transport.clear());
}
