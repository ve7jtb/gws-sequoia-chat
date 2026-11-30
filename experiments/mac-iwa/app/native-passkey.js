import {decode} from './ctap2-smartcard.js';
import init, {provisioning_verify_mldsa65,webauthn_verify_mldsa87} from './wasm/sequoia_iwa_verify.js';
import {verifyFidontAttestation} from './native-passkey-attestation.js';

// The diagnostic keeps a disposable credential's public key and PRF test
// state in memory. It has no dependency on the credential vault.
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', {fatal:true});
const bytes = value => new Uint8Array(value);
const random = () => crypto.getRandomValues(new Uint8Array(32));
const base64url = value => btoa(String.fromCharCode(...value)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const equal = (a,b) => a.length === b.length && a.every((byte,i) => byte === b[i]);
const digest = async value => bytes(await crypto.subtle.digest('SHA-256',value));
const requireValue = (condition,message) => {if(!condition)throw Error(message);};
const nativePasskeyAlgorithms = Object.freeze({
 'ES256':{cose:-7},
 'ML-DSA-65':{cose:-49,publicBytes:1952,verify:(key,signed,signature)=>
  provisioning_verify_mldsa65(key,signed,new Uint8Array(),signature)},
 'ML-DSA-87':{cose:-50,publicBytes:2592,verify:webauthn_verify_mldsa87}
});

function clientData(response, type, challenge, origin){
 const raw = bytes(response.clientDataJSON);
 const data = JSON.parse(decoder.decode(raw));
 requireValue(data.type===type && data.challenge===base64url(challenge) &&
  data.origin===origin && data.crossOrigin!==true && data.topOrigin===undefined,
 'WebAuthn challenge, origin, or ceremony type mismatch.');
 return raw;
}

async function authenticatorData(raw, rpId){
 requireValue(raw.length>=37 && equal(raw.subarray(0,32),await digest(encoder.encode(rpId))),
  'Authenticator RP ID hash mismatch.');
 // UP and UV must both be set for this platform diagnostic.
 requireValue((raw[32]&5)===5,'The authenticator did not prove user presence and verification.');
}

// WebAuthn encodes ES256 signatures as DER integers. Web Crypto expects
// the two fixed-width scalars concatenated. Reject non-canonical encodings.
export function es256Signature(der){
 requireValue(der.length>=8 && der.length<=72 && der[0]===0x30 &&
  der[1]===der.length-2,'Invalid ES256 signature sequence.');
 const signature=new Uint8Array(64);
 let offset=2;
 for(const start of [0,32]){
  const tag=der[offset++],length=der[offset++];
  requireValue(tag===2 && length>=1 && length<=33 && offset+length<=der.length,
   'Invalid ES256 signature integer.');
  let scalar=der.subarray(offset,offset+length);
  requireValue(!(scalar[0]&128) && (length===1||scalar[0]!==0||(scalar[1]&128)),
   'Non-canonical ES256 signature integer.');
  if(scalar[0]===0)scalar=scalar.subarray(1);
  requireValue(scalar.length<=32,'Invalid ES256 scalar width.');
  signature.set(scalar,start+32-scalar.length);
  offset+=length;
 }
 requireValue(offset===der.length,'Unexpected ES256 signature data.');
 return signature;
}

function extensionOutput(credential){
 const first=credential.getClientExtensionResults().prf?.results?.first;
 if(!first)return null;
 const output=bytes(first);
 requireValue(output.length===32,'Unexpected PRF output length.');
 return output;
}

export function createNativePasskeyDiagnostic({credentials,origin,rpId}){
 // JavaScript claims the package hostname. Chromium uses the signed IWA
 // origin as the authenticator RP ID so an HTTPS hostname cannot share it.
 const authenticatorRpId='isolated-app://'+rpId;
 requireValue(origin===authenticatorRpId,'This diagnostic requires the installed IWA origin.');
 let enrolled,epoch=0;
 function clear(){epoch++;enrolled?.prfCheck?.fill(0);enrolled=undefined;}
 function current(generation){requireValue(epoch===generation,'Passkey diagnostic was reset.');}
 return {
  clear,
  async register(signal,algorithm='ES256',attestationTest){
   const profile=Object.hasOwn(nativePasskeyAlgorithms,algorithm)&&nativePasskeyAlgorithms[algorithm];
   requireValue(profile,'Unsupported native passkey diagnostic algorithm.');
   const {cose:coseAlgorithm,publicBytes}=profile;
   if(attestationTest)requireValue(coseAlgorithm===-50&&['packed','mtc'].includes(attestationTest.format)&&attestationTest.trust,
    'FIDOnt attestation requires ML-DSA-87 and public lab trust data.');
   clear();
   const generation=epoch,challenge=random(),salt=random();
   const credential=await credentials.create({signal,publicKey:{
    rp:{id:rpId,name:'Sequoia Chat Lab diagnostic'},
    user:{id:random(),name:'sequoia-diagnostic-'+crypto.randomUUID(),displayName:'Sequoia Chat Lab test passkey'},
    challenge,pubKeyCredParams:[{type:'public-key',alg:coseAlgorithm}],timeout:60000,
    ...(attestationTest?{attestation:'direct',attestationFormats:[attestationTest.format]}:{attestation:'none'}),
    authenticatorSelection:{authenticatorAttachment:'platform',residentKey:'required',userVerification:'required'},
    extensions:{prf:{eval:{first:salt}}}
   }});
   const response=credential?.response;
   requireValue(credential?.type==='public-key' && credential.authenticatorAttachment==='platform' &&
    response?.getPublicKeyAlgorithm()===coseAlgorithm,`The browser did not return a platform ${algorithm} credential.`);
   const rawClient=clientData(response,'webauthn.create',challenge,origin);
   const raw=bytes(response.getAuthenticatorData());
   await authenticatorData(raw,authenticatorRpId);
   const id=bytes(credential.rawId),idLength=(raw[53]<<8)|raw[54];
   requireValue(raw.length>=55 && (raw[32]&64)!==0 && idLength>0 &&
    raw.length>55+idLength && equal(raw.subarray(55,55+idLength),id),'Attested credential ID mismatch.');
   let verify;
   if(publicBytes){
    // COSE AKP stores the raw public key in label -1. Read it from
    // authenticator data so this also works when the browser omits SPKI.
    const {value:cose}=decode(raw.subarray(55+idLength),true);
    const key=cose instanceof Map&&cose.get(-1);
    requireValue(key instanceof Uint8Array&&key.length===publicBytes&&cose.get(1)===7&&cose.get(3)===coseAlgorithm,
     `Invalid ${algorithm} COSE public key.`);
    await init();
    // ML-DSA takes the full WebAuthn signed message and an empty context.
    verify=(signature,signed)=>profile.verify(key,signed,signature);
   }else{
    const key=await crypto.subtle.importKey('spki',response.getPublicKey(),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
    verify=(signature,signed)=>crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,es256Signature(signature),signed);
   }
   if(attestationTest)await verifyFidontAttestation(attestationTest.format,attestationTest.trust,
    bytes(response.attestationObject),raw,rawClient);
   const prfEnabled=credential.getClientExtensionResults().prf?.enabled===true;
   const output=extensionOutput(credential);
   let prfCheck;
   try{
    requireValue(!attestationTest||prfEnabled&&output,'Attested registration did not return PRF output.');
    if(output)prfCheck=await digest(output);
   }finally{output?.fill(0);}
   current(generation);
   enrolled={id,verify,salt,prfCheck,creationPrf:!!prfCheck,attested:!!attestationTest};
   return {prfEnabled,prfOutput:!!prfCheck};
  },
  async assert(signal){
   requireValue(enrolled,'Create a test passkey first.');
   const generation=epoch,credentialRecord=enrolled,challenge=random();
   const {id,verify,salt}=credentialRecord;
   const credential=await credentials.get({signal,publicKey:{
    rpId,challenge,allowCredentials:[{type:'public-key',id,transports:['internal']}],
    userVerification:'required',timeout:60000,extensions:{prf:{eval:{first:salt}}}
   }});
   requireValue(credential?.type==='public-key' && equal(bytes(credential.rawId),id),'Assertion credential ID mismatch.');
   const response=credential.response,raw=bytes(response.authenticatorData);
   const clientHash=await digest(clientData(response,'webauthn.get',challenge,origin));
   await authenticatorData(raw,authenticatorRpId);
   const signed=new Uint8Array(raw.length+clientHash.length);
   signed.set(raw);signed.set(clientHash,raw.length);
   requireValue(await verify(bytes(response.signature),signed),'Invalid platform assertion signature.');
   const output=extensionOutput(credential);
   if(!output){current(generation);requireValue(!credentialRecord.attested,'Attested credential assertion did not return PRF output.');return {prf:'unavailable'};}
   let result;
   try{result=await digest(output);}finally{output.fill(0);}
   current(generation);
   if(credentialRecord.prfCheck){
    const matches=equal(credentialRecord.prfCheck,result);result.fill(0);
    requireValue(matches,'PRF returned a different value for the same credential and input.');
    return {prf:credentialRecord.creationPrf?'matches-registration':'verified'};
   }
   credentialRecord.prfCheck=result;
   return {prf:'received'};
  }
 };
}
