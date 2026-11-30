import {decode} from './ctap2-smartcard.js';
import {webauthn_verify_mldsa87} from './wasm/sequoia_iwa_verify.js';

const fidontAaguid=Uint8Array.of(0xde,0xad,0xbe,0xef,0,0,0,0,0,0,0xde,0xad,0xbe,0xef,0,0);
const equal=(left,right)=>left instanceof Uint8Array&&left.length===right.length&&left.every((byte,index)=>byte===right[index]);
function requireValue(condition,message){if(!condition)throw Error(message);}
function publicBytes(text){
 requireValue(typeof text==='string'&&/^[A-Za-z0-9_-]+$/.test(text),'Expected base64url public trust data.');
 return Uint8Array.from(atob(text.replace(/-/g,'+').replace(/_/g,'/')),character=>character.charCodeAt(0));
}
function mlDsa87Key(key){
 const raw=key instanceof Map&&key.get(-1);
 requireValue(raw instanceof Uint8Array&&raw.length===2592&&key.get(1)===7&&key.get(3)===-50,
  'Expected an ML-DSA-87 AKP batch key.');
 return raw;
}

export function parseFidontTrust(trust){
 // This file is selected independently of the authenticator response. The
 // packed key must be extracted from the pinned certificate by the fixture
 // producer. The MTC entry is selected from the trusted public lab metadata.
 const certificate=publicBytes(trust.packed.certificate);
 const packedKey=publicBytes(trust.packed.publicKey);
 const {serial}=trust.mtc;
 const caId=publicBytes(trust.mtc.caId);
 const mtcKey=mlDsa87Key(decode(publicBytes(trust.mtc.coseKey)));
 requireValue(packedKey.length===2592&&Number.isSafeInteger(serial)&&serial>0,'Invalid public FIDOnt trust fixture.');
 return {certificate,packedKey,serial,caId,mtcKey};
}

export async function verifyFidontAttestation(format,trust,object,authData,clientData){
 requireValue(format==='packed'||format==='mtc','Unsupported FIDOnt attestation format.');
 const parsed=decode(object);
 requireValue(parsed instanceof Map&&parsed.get('fmt')===format,`Expected ${format} attestation from the browser.`);
 requireValue(equal(parsed.get('authData'),authData)&&equal(authData.subarray(37,53),fidontAaguid),
  'Attested data or FIDOnt AAGUID mismatch.');
 const statement=parsed.get('attStmt');
 const signature=statement instanceof Map&&statement.get('sig');
 requireValue(signature instanceof Uint8Array&&signature.length===4627&&statement.get('alg')===-50,
  'Invalid ML-DSA-87 attestation signature format.');
 let key;
 if(format==='packed'){
  const chain=statement.get('x5c');
  requireValue(Array.isArray(chain)&&equal(chain[0],trust.certificate),'Packed attestation certificate does not match the lab pin.');
  key=trust.packedKey;
 }else{
  // The lab mTC format identifies its signer by an exact CA ID and serial.
  // This checks the pinned metadata entry without asserting Merkle issuance.
  const entry=statement.get('mtcCert');
  requireValue(entry instanceof Map&&entry.get('serial')===trust.serial&&equal(entry.get('caId'),trust.caId),
   'MTC batch identifier does not match the trusted lab metadata.');
  key=trust.mtcKey;
 }
 const clientHash=new Uint8Array(await crypto.subtle.digest('SHA-256',clientData));
 const signed=new Uint8Array(authData.length+clientHash.length);
 signed.set(authData);signed.set(clientHash,authData.length);
 requireValue(webauthn_verify_mldsa87(key,signed,signature),`Invalid ${format} attestation signature.`);
}
