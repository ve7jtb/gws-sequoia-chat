import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {createNativePasskeyDiagnostic,es256Signature} from '../app/native-passkey.js';
import {parseFidontTrust} from '../app/native-passkey-attestation.js';
import {encode} from '../app/ctap2-smartcard.js';
import {initSync} from '../app/wasm/sequoia_iwa_verify.js';

const rpId='synthetic-test-package',origin='isolated-app://'+rpId;
const id=Buffer.from([0,1,2,3]);
const hash=value=>createHash('sha256').update(value).digest();
function fixture(creationPrf,algorithm='ES256',batch){
 const coseAlg={'ES256':-7,'ML-DSA-65':-49,'ML-DSA-87':-50}[algorithm];
 const publicBytes={'ML-DSA-65':1952,'ML-DSA-87':2592}[algorithm];
 const {publicKey,privateKey}=publicBytes?generateKeyPairSync(algorithm.toLowerCase()):generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const spki=publicKey.export({format:'der',type:'spki'});
 const raw=(flags,rp=origin)=>Buffer.concat([hash(rp),Buffer.from([flags]),Buffer.alloc(4)]);
 const client=(type,request,clientOrigin=origin)=>Buffer.from(JSON.stringify({
  type,challenge:Buffer.from(request.challenge).toString('base64url'),origin:clientOrigin,crossOrigin:false
 }));
 let assertionOptions={},registeredSalt;
 const credentials={
  async create({publicKey:request}){
   assert.equal(request.rp.id,rpId);
   assert.deepEqual(request.authenticatorSelection,{
    authenticatorAttachment:'platform',residentKey:'required',userVerification:'required'
   });
   registeredSalt=Buffer.from(request.extensions.prf.eval.first);
   assert.deepEqual(request.pubKeyCredParams,[{type:'public-key',alg:coseAlg}]);
   // Node's independent ML-DSA implementation generates the signature and
   // exports an RFC 9881 SPKI, whose bit-string payload is the raw COSE key.
   const cose=publicBytes?encode(new Map([[1,7],[3,coseAlg],[-1,spki.subarray(-publicBytes)]])):Buffer.from([0xa0]);
   const clientDataJSON=client('webauthn.create',request);
   const aaguid=batch?Buffer.from('deadbeef000000000000deadbeef0000','hex'):Buffer.alloc(16);
   const attestation=Buffer.concat([raw(0x45),aaguid,Buffer.from([0,id.length]),id,cose]);
   let attestationObject;
   if(batch){
    assert.equal(request.attestation,'direct');
    assert.deepEqual(request.attestationFormats,[batch.format]);
    const sig=sign(null,Buffer.concat([attestation,hash(clientDataJSON)]),batch.privateKey);
    if(assertionOptions.tamperedAttestation)sig[0]^=1;
    const statement=new Map([['alg',-50],['sig',sig]]);
    if(batch.format==='packed')statement.set('x5c',[batch.certificate]);
    else statement.set('mtcCert',new Map([['caId',batch.caId],['serial',batch.serial]]));
    attestationObject=encode(new Map([['fmt',batch.format],['authData',attestation],['attStmt',statement]]));
   }
   return {type:'public-key',authenticatorAttachment:'platform',rawId:id,response:{
    clientDataJSON,getAuthenticatorData:()=>attestation,attestationObject,
    getPublicKeyAlgorithm:()=>assertionOptions.fallback?-7:coseAlg,getPublicKey:()=>publicBytes?null:spki
   },getClientExtensionResults:()=>creationPrf===undefined?{}:{
    prf:{enabled:true,results:{first:Buffer.alloc(32,creationPrf)}}
   }};
  },
  async get({publicKey:request}){
   assert.deepEqual(Buffer.from(request.allowCredentials[0].id),id);
   assert.equal(request.rpId,rpId);
   assert.deepEqual(Buffer.from(request.extensions.prf.eval.first),registeredSalt);
   assert.equal(request.userVerification,'required');
   const options=assertionOptions,authenticatorData=raw(options.flags??5,options.authenticatorRp);
   if(options.wrongRp)authenticatorData[0]^=1;
   const clientDataJSON=client('webauthn.get',request,options.origin);
   const signature=sign(publicBytes?null:'sha256',Buffer.concat([authenticatorData,hash(clientDataJSON)]),privateKey);
   if(options.tampered)signature[signature.length-1]^=1;
   const results=options.prf===undefined?{}:{prf:{results:{first:Buffer.alloc(32,options.prf)}}};
   return {type:'public-key',rawId:id,response:{clientDataJSON,authenticatorData,signature},
    getClientExtensionResults:()=>results};
  }
 };
 return {probe:createNativePasskeyDiagnostic({credentials,origin,rpId}),set:options=>assertionOptions=options};
}

test('packed and MTC verify independent batch signatures and require registration and assertion PRF',async()=>{
 initSync({module:readFileSync(new URL('../app/wasm/sequoia_iwa_verify_bg.wasm',import.meta.url))});
 const {publicKey,privateKey}=generateKeyPairSync('ml-dsa-87');
 const key=publicKey.export({format:'der',type:'spki'}).subarray(-2592);
 const certificate=Buffer.from('synthetic certificate pin'),caId=Buffer.from('synthetic CA'),serial=73;
 const b64=value=>Buffer.from(value).toString('base64url');
 const trust=parseFidontTrust({packed:{certificate:b64(certificate),publicKey:b64(key)},
  mtc:{caId:b64(caId),serial,coseKey:b64(encode(new Map([[1,7],[3,-50],[-1,key]])))}});
 for(const format of ['packed','mtc']){
  const batch={format,privateKey,certificate,caId,serial};
  const options={format,trust};
  const {probe,set}=fixture(7,'ML-DSA-87',batch);
  const wrongTrust=format==='packed'?{...trust,certificate:Buffer.of(0)}:{...trust,serial:serial+1};
  await assert.rejects(probe.register(undefined,'ML-DSA-87',{format,trust:wrongTrust}),/does not match/);
  set({tamperedAttestation:true});
  await assert.rejects(probe.register(undefined,'ML-DSA-87',options),/attestation signature/);
  set({});
  await probe.register(undefined,'ML-DSA-87',options);
  await assert.rejects(probe.assert(),/did not return PRF/);
  set({prf:7});
  assert.deepEqual(await probe.assert(),{prf:'matches-registration'});
  const withoutPrf=fixture(undefined,'ML-DSA-87',batch).probe;
  await assert.rejects(withoutPrf.register(undefined,'ML-DSA-87',options),/registration did not return PRF/);
 }
});
test('a valid assertion can succeed without PRF, then verify stable PRF output when available',async()=>{
 const {probe,set}=fixture();
 assert.deepEqual(await probe.register(),{prfEnabled:false,prfOutput:false});
 assert.deepEqual(await probe.assert(),{prf:'unavailable'});
 set({prf:7});
 assert.deepEqual(await probe.assert(),{prf:'received'});
 assert.deepEqual(await probe.assert(),{prf:'verified'});
 set({prf:8});await assert.rejects(probe.assert(),/different value/);
 probe.clear();await assert.rejects(probe.assert(),/Create a test passkey/);
});
test('rejects cross-origin, wrong RP, absent verification and tampered signatures',async()=>{
 const {probe,set}=fixture();
 await probe.register();
 for(const [options,message] of [
  [{origin:'https://example.invalid'},/origin/],[{wrongRp:true},/RP ID/],
  [{authenticatorRp:rpId},/RP ID/],[{authenticatorRp:'isolated-app://another-package'},/RP ID/],
  [{flags:1},/verification/],[{tampered:true},/signature/]
 ]){
  set(options);await assert.rejects(probe.assert(),message);
 }
 assert.throws(()=>es256Signature(Uint8Array.of(0x30,7,2,2,0,1,2,1,1)),/canonical/);
});

test('requires the signed IWA origin to match the browser-facing package ID',()=>{
 for(const origin of ['https://'+rpId,'isolated-app://another-package']){
  assert.throws(()=>createNativePasskeyDiagnostic({credentials:{},origin,rpId}),/installed IWA origin/);
 }
});

test('first assertion reproduces the PRF returned at registration',async()=>{
 const {probe,set}=fixture(7);
 assert.deepEqual(await probe.register(),{prfEnabled:true,prfOutput:true});
 set({prf:7});
 assert.deepEqual(await probe.assert(),{prf:'matches-registration'});
 set({prf:8});
 await assert.rejects(probe.assert(),/different value/);
});

for(const algorithm of ['ML-DSA-65','ML-DSA-87']){
 test(`${algorithm} verifies in WASM, checks PRF, and rejects fallback and tampering`,async()=>{
  initSync({module:readFileSync(new URL('../app/wasm/sequoia_iwa_verify_bg.wasm',import.meta.url))});
  const {probe,set}=fixture(7,algorithm);
  set({fallback:true});
  await assert.rejects(probe.register(undefined,algorithm),new RegExp(`platform ${algorithm}`));
  set({prf:7});
  assert.deepEqual(await probe.register(undefined,algorithm),{prfEnabled:true,prfOutput:true});
  assert.deepEqual(await probe.assert(),{prf:'matches-registration'});
  set({tampered:true,prf:7});
  await assert.rejects(probe.assert(),/signature/);
 });
}
