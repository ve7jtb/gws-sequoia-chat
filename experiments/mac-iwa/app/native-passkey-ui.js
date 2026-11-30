import {createNativePasskeyDiagnostic} from './native-passkey.js';
import {parseFidontTrust} from './native-passkey-attestation.js';

const createButton=document.getElementById('native-passkey-create');
const assertButton=document.getElementById('native-passkey-assert');
const algorithm=document.getElementById('native-passkey-algorithm');
const attestationFormat=document.getElementById('native-passkey-attestation-format');
const trustFile=document.getElementById('native-passkey-trust');
const status=document.getElementById('native-passkey-status');
const platform=globalThis.PublicKeyCredential;
const diagnostic=createNativePasskeyDiagnostic({
 credentials:navigator.credentials,origin:location.origin,rpId:location.hostname
});
let active,trust,registered=false;
function render(){
 document.getElementById('native-passkey-check').disabled=!!active;
 algorithm.disabled=!!active;
 if(attestationFormat)attestationFormat.disabled=!!active;
 if(trustFile)trustFile.disabled=!!active;
 createButton.disabled=!!active||registered||!platform||!!attestationFormat&&!trust;
 assertButton.disabled=!!active||!registered;
}
async function run(label,inspect){
 if(active)return;
 const controller=new AbortController();
 active=controller;render();status.textContent=label;
 try{
  const report=await inspect(controller.signal);
  if(!controller.signal.aborted)status.textContent=report;
 }catch(error){
  if(!controller.signal.aborted)status.textContent=label+'\n'+error.name+': '+error.message;
 }finally{if(active===controller){active=null;render();}}
}
function reset(){
 active?.abort();active=null;registered=false;diagnostic.clear();status.textContent='';render();
}
algorithm.onchange=reset;
if(attestationFormat)attestationFormat.onchange=reset;
if(trustFile)trustFile.onchange=()=>{
 reset();trust=undefined;render();
 return run('Loading public FIDOnt trust…',async signal=>{
  const file=trustFile.files[0];
  if(!file||file.size>65536)throw Error('Choose the public lab trust JSON (up to 64 KiB).');
  const value=parseFidontTrust(JSON.parse(await file.text()));
  if(!signal.aborted)trust=value;
  return 'Public FIDOnt trust loaded. Ready to create a test passkey.';
 });
};
document.getElementById('native-passkey-check').onclick=()=>run('Checking browser support…',async()=>{
 const policy=document.permissionsPolicy||document.featurePolicy;
 const enabled=feature=>policy?policy.allowsFeature(feature)?'allowed':'blocked':'unknown';
 const available=!!await platform?.isUserVerifyingPlatformAuthenticatorAvailable?.();
 return 'Platform authenticator: '+(available?'available':'unavailable')+
  '\nRegistration policy: '+enabled('publickey-credentials-create')+
  '\nAssertion policy: '+enabled('publickey-credentials-get')+
  '\nPRF support is determined by a test credential.';
});
createButton.onclick=()=>run('Creating a test platform passkey…',async signal=>{
 const format=attestationFormat?.value;
 const result=await diagnostic.register(signal,algorithm.value,format?{format,trust}:undefined);
 registered=true;
 return `${algorithm.value} platform registration verified.${format?`\nFIDOnt ${format} attestation signature verified.`:''}\nPRF reported at registration: `+(result.prfOutput?'32-byte output received':result.prfEnabled?'supported, no output returned':'unavailable')+
  '\nChoose Verify assertion to check the credential signature.';
});
assertButton.onclick=()=>run('Requesting a verified platform assertion…',async signal=>{
 const {prf}=await diagnostic.assert(signal);
 const results={
  unavailable:'PRF output unavailable from this authenticator.',
  received:'PRF output returned. Verify a second assertion to check that it repeats.',
  'matches-registration':'PRF verified. Assertion reproduced the registration output.',
  verified:'PRF verified. The same credential and input produced the same value.'
 };
 const format=attestationFormat?.value;
 return `${algorithm.value} platform assertion verified.${format?`\nFIDOnt ${format} attested registration verified.`:''}\n`+results[prf];
});
window.addEventListener('iwa-vault-locked',reset);
window.addEventListener('pagehide',reset);
render();
