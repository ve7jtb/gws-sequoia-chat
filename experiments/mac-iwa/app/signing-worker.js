// All OpenPGP framing, v6 salt generation and hashing stay in this worker.
// Only the prepared digest leaves it for hardware signing. A fresh worker is
// created for each message and destroyed on success, cancellation or failure.
import init, {prepare_signing, finalize_signing, cancel_signing, encrypt_signed, inspect_public, companion_complete} from './wasm/sequoia_iwa_verify.js';
import {composeMime} from './message-mime.js';
import {completeCompanion} from './companion/complete.js';
import {signingFailurePhase} from './signing-phases.js';

let stage = 'new', requestId, material, componentRequest, detached, failurePhase = 'signing-preparation';
self.onmessage = async ({data}) => {
  try {
    if (!data || JSON.stringify(data).length > 800000) throw Error('Request limit');
    if (stage === 'new' && ['prepare','prepare-detached'].includes(data.type)) {
      // Mark the worker occupied before asynchronous module initialization.
      // A duplicate prepare cannot replace its pending payload or v6 salt.
      stage = 'preparing';
      requestId = data.requestId;
      if (!/^[A-F0-9]{64}$/.test(requestId)) throw Error('Invalid operation');
      material = data.material;
      detached=data.type==='prepare-detached';
      if(!material||!/^[a-f0-9]{48}$/.test(material.review))throw Error('Signing review required');
      let payload;
      if(detached){
       if(typeof data.payload!=='string'||data.payload.length<1||data.payload.length>2048)throw Error('Detached payload limit');
       payload=data.payload;
      }else{
       const compose=data.compose;
       if(!compose||compose.sender!==material.senderEmail||compose.recipient!==material.recipientEmail||
          compose.subject!==material.subject)throw Error('Compose binding mismatch');
       payload=composeMime(compose);
       // Reserve room for both clear and signed packet streams before prompting.
       const bytes=Math.floor(payload.length/4)*3;
       const envelopeBound=payload.length+Math.ceil((bytes+8192)/3)*4+
         material.senderCertificate.length+material.recipientCertificate.length+JSON.stringify(material.additionalRecipients||[]).length+4096;
       if(envelopeBound>800000)throw Error('Signed encryption envelope limit');
      }
      await init();
      // A malformed request queued during initialization can cancel this one.
      if(stage!=='preparing')throw Error('Cancelled operation');
      const own=JSON.parse(inspect_public(JSON.stringify({certificate:material.senderCertificate})));
      if(detached){
       if(own.version!==6)throw Error('Detached backup signature requires a v6 identity');
      }else{
       const peer=JSON.parse(inspect_public(JSON.stringify({certificate:material.recipientCertificate})));
       if((own.version===5)!==(peer.version===5))throw Error('Select v5 certificates for both ends of LibrePGP compatibility');
      }
      const request = componentRequest = JSON.parse(prepare_signing(JSON.stringify({
        senderCertificate: material.senderCertificate, senderEmail: material.senderEmail,
        payload, requestId
      })));
      if (request.signingFingerprint !== material.signingFingerprint) throw Error('Selected signing key changed');
      stage = 'waiting';
      self.postMessage({type: 'sign-request', requestId, request});
      return;
    }
    if (stage === 'waiting' && data.type === 'finalize' && data.requestId === requestId) {
      // Finalization consumes the stored state, checks both returned signature
      // components, and verifies the exact retained payload before release.
      stage = 'finalizing';
      // Companion unwrapping and software components exist only in this disposable
      // worker. The native host contributes card operations; it never receives
      // plaintext .p12 bytes, and no software key can replace a required card key.
      let signature;
      try {
        // These labels describe boundaries only; no thrown WASM/native text is
        // retained. A successful native return does not yet prove the software
        // companion restored or the complete OpenPGP signature verified.
        failurePhase = data.signature?.companion ? 'companion-completion' : 'signature-finalization';
        signature = await completeCompanion('sign', material.senderCertificate, componentRequest, data.signature, companion_complete);
        if (stage !== 'finalizing') throw Error('Cancelled operation');
      } finally { if (data.signature) delete data.signature.companionShared; }
      failurePhase = 'signature-finalization';
      const signed = JSON.parse(finalize_signing(JSON.stringify(signature)));
      if (signed.requestId !== requestId) throw Error('Operation mismatch');
      if(detached){
       stage='done';material=componentRequest=undefined;
       self.postMessage({type:'detached',requestId,signature:signed.signature});
       self.close();return;
      }
      // Pass only encryption inputs: the detached signature and operation
      // metadata are not part of encrypt_signed's contract or size budget.
      failurePhase = 'recipient-encryption';
      const encrypted = JSON.parse(encrypt_signed(JSON.stringify({
        senderCertificate: signed.senderCertificate, signed: signed.signed, payload: signed.payload,
        recipientCertificate: material.recipientCertificate,
        recipientFingerprint: material.recipientFingerprint, recipientEmail: material.recipientEmail,
        additionalRecipients: material.additionalRecipients, encryptToSelf: material.encryptToSelf
      })));
      stage = 'done'; material = componentRequest = undefined;
      self.postMessage({type: 'complete', requestId, cipher: encrypted.cipher});
      self.close();
      return;
    }
    failurePhase = 'signing-protocol';
    throw Error('Unexpected signing phase');
  } catch (_) {
    stage = 'failed'; material = componentRequest = undefined;
    // init may have failed before the export exists. Regardless, closing this
    // worker drops all state and never falls back to native packet construction.
    try {cancel_signing();} catch (_) {}
    self.postMessage({type: 'error', requestId, failurePhase: signingFailurePhase(failurePhase)});
    self.close();
  }
};
