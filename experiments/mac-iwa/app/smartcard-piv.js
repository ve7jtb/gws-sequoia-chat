// Web Smart Card (navigator.smartCard) YubiKey PIV transport.
// Supports read-only PIV inspection, authenticated mapped-slot hardware audit,
// and explicit PIN-authorized PIV operations (signDigest, decapsulateComponents, classical ECDH)
// directly over PC/SC without the extension, native host, or PKCS#11.
(function(global){
'use strict';

const PIV_AID = new Uint8Array([0xA0,0x00,0x00,0x03,0x08,0x00,0x00,0x10,0x00]);
const LEVEL3_SLOTS = [
  {id:0x9C, hex:'9c', role:'Signing (ML-DSA-65)'},
  {id:0x84, hex:'84', role:'Signing (Ed25519)'},
  {id:0x9D, hex:'9d', role:'Decryption (ML-KEM-768)'},
  {id:0x85, hex:'85', role:'Decryption (X25519)'},
];
const ALL_24_SLOTS = [
  0x9A,0x9C,0x9D,0x9E,
  0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8A,0x8B,
  0x8C,0x8D,0x8E,0x8F,0x90,0x91,0x92,0x93,0x94,0x95,
].map(id=>({id, hex:id.toString(16).padStart(2,'0')}));
const VAULT_ECDH_SLOTS = [
  0x9D,
  0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8A,0x8B,
  0x8C,0x8D,0x8E,0x8F,0x90,0x91,0x92,0x93,0x94,0x95,
].map(id=>({id, hex:id.toString(16).padStart(2,'0')}));
const SPKI_P256_PREFIX = new Uint8Array([
  0x30,0x59,0x30,0x13,0x06,0x07,0x2A,0x86,0x48,0xCE,0x3D,0x02,0x01,
  0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07,0x03,0x42,0x00,
]);
const SPKI_P384_PREFIX = new Uint8Array([
  0x30,0x76,0x30,0x10,0x06,0x07,0x2A,0x86,0x48,0xCE,0x3D,0x02,0x01,
  0x06,0x05,0x2B,0x81,0x04,0x00,0x22,0x03,0x62,0x00,
]);

const ALGO_NAMES = {
  0x06:'RSA-1024', 0x07:'RSA-2048', 0x05:'RSA-3072', 0x16:'RSA-4096',
  0x11:'ECCP256', 0x14:'ECCP384', 0xE0:'Ed25519', 0xE1:'X25519',
  0xE2:'ML-DSA-44', 0xE3:'ML-DSA-65', 0xE4:'ML-DSA-87', 0xE6:'ML-KEM-768', 0xE7:'ML-KEM-1024',
};
const SPKI_ALGID_DER = {
  // FIPS 204 ML-DSA-44, used by the independent SSH pair.
  0xE2: new Uint8Array([0x30,0x0B,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x03,0x11]),
  0x11: new Uint8Array([0x30,0x13,0x06,0x07,0x2A,0x86,0x48,0xCE,0x3D,0x02,0x01,0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07]),
  0x14: new Uint8Array([0x30,0x10,0x06,0x07,0x2A,0x86,0x48,0xCE,0x3D,0x02,0x01,0x06,0x05,0x2B,0x81,0x04,0x00,0x22]),
  0xE0: new Uint8Array([0x30,0x05,0x06,0x03,0x2B,0x65,0x70]),
  0xE1: new Uint8Array([0x30,0x05,0x06,0x03,0x2B,0x65,0x6E]),
  0xE3: new Uint8Array([0x30,0x0B,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x03,0x12]),
  0xE4: new Uint8Array([0x30,0x0B,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x03,0x13]),
  0xE6: new Uint8Array([0x30,0x0B,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x04,0x02]),
  0xE7: new Uint8Array([0x30,0x0B,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x04,0x03]),
};
const PRIMARY_BUNDLE_BANK = 0x5F5000;
const MAX_PUBLIC_BUNDLE = 65536;
const MAX_SAFE_GEN = 9007199254740991;
const PIN_POLICY = {1:'never', 2:'once', 3:'always', 4:'match-once', 5:'match-always'};
const TOUCH_POLICY = {1:'never', 2:'always', 3:'cached'};
const ORIGIN_NAME = {1:'generated', 2:'imported'};

function toHex(bytes){
  return Array.from(new Uint8Array(bytes)).map(b=>b.toString(16).padStart(2,'0')).join('');
}

function toBase64(bytes){
  const b = new Uint8Array(bytes);
  let s = '';
  for(let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s);
}

function fromBase64(str){
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for(let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function encodeBerLength(len){
  if(len < 0x80) return new Uint8Array([len]);
  if(len < 0x100) return new Uint8Array([0x81, len]);
  if(len < 0x10000) return new Uint8Array([0x82, (len >> 8) & 0xFF, len & 0xFF]);
  return new Uint8Array([0x83, (len >> 16) & 0xFF, (len >> 8) & 0xFF, len & 0xFF]);
}

function encodeBerTlv(tag, value){
  const v = new Uint8Array(value);
  const tagBytes = tag > 0xFF ? new Uint8Array([(tag >> 8) & 0xFF, tag & 0xFF]) : new Uint8Array([tag]);
  const lenBytes = encodeBerLength(v.length);
  const out = new Uint8Array(tagBytes.length + lenBytes.length + v.length);
  out.set(tagBytes, 0);
  out.set(lenBytes, tagBytes.length);
  out.set(v, tagBytes.length + lenBytes.length);
  return out;
}

function concatBytes(...parts){
  const total = parts.reduce((n, p)=>n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for(const p of parts){ out.set(p, off); off += p.length; }
  return out;
}

function buildSelectPivApdu(){
  return concatBytes(new Uint8Array([0x00,0xA4,0x04,0x00,PIV_AID.length]), PIV_AID);
}

function buildGetMetadataApdu(slotId){
  return new Uint8Array([0x00,0xF7,0x00,slotId & 0xFF]);
}

function buildVerifyPinApdu(pinBytes){
  if(!pinBytes || pinBytes.length < 6 || pinBytes.length > 8 ||
     !pinBytes.every(byte=>byte>=0x20 && byte<=0x7e)){
    throw Error('PIV PIN must be 6 to 8 printable ASCII characters.');
  }
  const apdu = new Uint8Array(13);
  apdu.set([0x00, 0x20, 0x00, 0x80, 0x08], 0);
  apdu.fill(0xFF, 5);
  apdu.set(pinBytes, 5);
  return apdu;
}

function buildGeneralAuthenticateData(inputTag, inputBytes){
  // Dynamic Authentication Template: 7C [ 82 00 | <inputTag> <inputBytes> ]
  const inner = concatBytes(
    encodeBerTlv(0x82, new Uint8Array(0)),
    encodeBerTlv(inputTag, inputBytes)
  );
  return encodeBerTlv(0x7C, inner);
}

function buildChainedApdus(ins, p1, p2, data, maxChunk = 255){
  const payload = new Uint8Array(data || 0);
  if(payload.length === 0){
    return [new Uint8Array([0x00, ins, p1, p2, 0x00])];
  }
  const apdus = [];
  for(let off = 0; off < payload.length; off += maxChunk){
    const end = Math.min(off + maxChunk, payload.length);
    const isLast = end === payload.length;
    const chunk = payload.subarray(off, end);
    const cla = isLast ? 0x00 : 0x10;
    const apdu = new Uint8Array(5 + chunk.length + (isLast ? 1 : 0));
    apdu.set([cla, ins, p1, p2, chunk.length], 0);
    apdu.set(chunk, 5);
    if(isLast) apdu[5 + chunk.length] = 0x00; // Le=256 (0x00)
    apdus.push(apdu);
  }
  return apdus;
}

function splitSw(raw){
  const b = new Uint8Array(raw);
  if(b.length < 2) throw Error('Truncated APDU response');
  return {data:b.slice(0, b.length - 2), sw1:b[b.length - 2], sw2:b[b.length - 1]};
}

async function transmitChained(conn, apdu){
  let resp = splitSw(await conn.transmit(apdu));
  const chunks = [resp.data];
  let rounds = 0;
  while(resp.sw1 === 0x61){
    if(++rounds > 64) throw Error('Excessive GET RESPONSE chaining');
    resp = splitSw(await conn.transmit(new Uint8Array([0x00,0xC0,0x00,0x00,resp.sw2])));
    chunks.push(resp.data);
  }
  return {data: concatBytes(...chunks), sw:(resp.sw1 << 8) | resp.sw2};
}

async function transmitCommandChained(conn, ins, p1, p2, data){
  const apdus = buildChainedApdus(ins, p1, p2, data);
  let last = null;
  for(let i = 0; i < apdus.length; i++){
    const isLast = i === apdus.length - 1;
    if(!isLast){
      const r = splitSw(await conn.transmit(apdus[i]));
      const sw = (r.sw1 << 8) | r.sw2;
      if(sw !== 0x9000) return {data: r.data, sw};
    }else{
      last = await transmitChained(conn, apdus[i]);
    }
  }
  return last;
}

function parseBerTlv(bytes){
  const b = new Uint8Array(bytes);
  const out = new Map();
  let i = 0;
  while(i < b.length){
    let tag = b[i++];
    if((tag & 0x1F) === 0x1F){
      if(i >= b.length) throw Error('Truncated TLV tag');
      tag = (tag << 8) | b[i++];
    }
    if(i >= b.length) throw Error('Truncated TLV length');
    let len = b[i++];
    if(len & 0x80){
      const n = len & 0x7F;
      if(n === 0 || n > 3 || i + n > b.length) throw Error('Invalid TLV length');
      len = 0;
      for(let k = 0; k < n; k++) len = (len << 8) | b[i++];
    }
    if(i + len > b.length) throw Error('Truncated TLV value');
    out.set(tag, b.slice(i, i + len));
    i += len;
  }
  return out;
}

function parseSlotMetadata(bytes){
  const tlv = parseBerTlv(bytes);
  const algByte = tlv.get(0x01)?.[0];
  const pol = tlv.get(0x02);
  const originByte = tlv.get(0x03)?.[0];
  const pub = tlv.get(0x04) || new Uint8Array(0);
  const algorithm = algByte === undefined ? 'unknown'
    : (ALGO_NAMES[algByte] || ('0x' + algByte.toString(16).padStart(2,'0')));
  return {
    present: true,
    algorithmId: algByte ?? null,
    algorithm,
    pinPolicy: pol && pol.length >= 1 ? (PIN_POLICY[pol[0]] || ('0x' + pol[0].toString(16))) : 'unknown',
    touchPolicy: pol && pol.length >= 2 ? (TOUCH_POLICY[pol[1]] || ('0x' + pol[1].toString(16))) : 'unknown',
    origin: originByte === undefined ? 'unknown' : (ORIGIN_NAME[originByte] || ('0x' + originByte.toString(16))),
    publicKeyBytes: pub,
  };
}

function parsePinMetadata(bytes){
  const tlv = parseBerTlv(bytes);
  const retries = tlv.get(0x06);
  if(!retries || retries.length < 2) throw Error('Invalid PIV PIN metadata');
  return {maximum: retries[0], remaining: retries[1]};
}

function parseGeneralAuthenticateResponse(bytes){
  const outer = parseBerTlv(bytes);
  const body = outer.get(0x7C);
  if(!body) throw Error('Missing 0x7C Dynamic Authentication Template');
  const inner = parseBerTlv(body);
  const result = inner.get(0x82);
  if(!result) throw Error('Missing 0x82 response payload');
  return result;
}

function extractEcUncompressedPointFromSpki(spkiBytes){
  // DER SubjectPublicKeyInfo: SEQUENCE { SEQUENCE { alg }, BIT STRING (0x03 <len> 0x00 <0x04 ...>) }
  const b = new Uint8Array(spkiBytes);
  const seq = parseBerTlv(b).get(0x30);
  if(!seq) throw Error('Invalid SPKI SEQUENCE');
  let i = 0;
  // Skip AlgorithmIdentifier SEQUENCE (tag 0x30)
  if(seq[i++] !== 0x30) throw Error('Missing SPKI AlgorithmIdentifier');
  let algLen = seq[i++];
  if(algLen & 0x80){
    const n = algLen & 0x7F;
    algLen = 0;
    for(let k = 0; k < n; k++) algLen = (algLen << 8) | seq[i++];
  }
  i += algLen;
  if(seq[i++] !== 0x03) throw Error('Missing SPKI BIT STRING');
  let bitLen = seq[i++];
  if(bitLen & 0x80){
    const n = bitLen & 0x7F;
    bitLen = 0;
    for(let k = 0; k < n; k++) bitLen = (bitLen << 8) | seq[i++];
  }
  if(bitLen < 2 || seq[i++] !== 0x00) throw Error('Invalid SPKI BIT STRING padding');
  const point = seq.slice(i, i + bitLen - 1);
  if(point[0] !== 0x04 || (point.length !== 65 && point.length !== 97)){
    throw Error('Unsupported EC point in SPKI');
  }
  return point;
}

function extractEcPointFromPivMetadataPub(pubBytes){
  const b = new Uint8Array(pubBytes || 0);
  if(b.length === 0) throw Error('Empty PIV metadata public key');
  if(b[0] === 0x04 && (b.length === 65 || b.length === 97)) return b;
  let tlv = parseBerTlv(b);
  if(tlv.has(0x7F49)) tlv = parseBerTlv(tlv.get(0x7F49));
  const point = tlv.get(0x86);
  if(!point || point[0] !== 0x04 || (point.length !== 65 && point.length !== 97)){
    throw Error('Unsupported EC public key in PIV metadata');
  }
  return point;
}

function ecUncompressedPointToSpki(point, algId){
  const p = new Uint8Array(point);
  if(algId === 0x11 && p.length === 65) return concatBytes(SPKI_P256_PREFIX, p);
  if(algId === 0x14 && p.length === 97) return concatBytes(SPKI_P384_PREFIX, p);
  throw Error('Unsupported EC algorithm or point length for SPKI');
}

function pivMetadataToSpki(parsed){
  const algDer = SPKI_ALGID_DER[parsed.algorithmId];
  if(!algDer) throw Error('Unsupported PIV algorithm for SPKI: ' + parsed.algorithm);
  let tlv = parseBerTlv(parsed.publicKeyBytes || new Uint8Array(0));
  if(tlv.has(0x7F49)) tlv = parseBerTlv(tlv.get(0x7F49));
  const raw = tlv.get(0x86) || tlv.get(0x87) || tlv.get(0x88);
  if(!raw || !raw.length) throw Error('Missing raw public key in PIV metadata');
  const bitString = encodeBerTlv(0x03, concatBytes(new Uint8Array([0x00]), raw));
  return encodeBerTlv(0x30, concatBytes(algDer, bitString));
}

function buildGetDataApdu(tag24){
  const b2 = (tag24 >> 16) & 0xFF;
  const b1 = (tag24 >> 8) & 0xFF;
  const b0 = tag24 & 0xFF;
  return new Uint8Array([0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, b2, b1, b0, 0x00]);
}

async function readPivDataObject(conn, tag24){
  const res = await transmitChained(conn, buildGetDataApdu(tag24));
  if(res.sw === 0x6A82 || res.sw === 0x6A88) return null;
  if(res.sw !== 0x9000) throw Error(`GET DATA 0x${tag24.toString(16)} failed: SW=0x${res.sw.toString(16)}`);
  const tlv = parseBerTlv(res.data);
  return tlv.get(0x53) ?? res.data;
}

function readU64BeNumber(bytes, offset){
  let n = 0n;
  for(let i = 0; i < 8; i++) n = (n << 8n) | BigInt(bytes[offset + i]);
  if(n > BigInt(MAX_SAFE_GEN)) throw Error('Public bundle generation exceeds safe integer limit');
  return Number(n);
}

function readU32Be(bytes, offset){
  return (((bytes[offset] << 24) >>> 0) + (bytes[offset + 1] << 16) + (bytes[offset + 2] << 8) + bytes[offset + 3]);
}

function asciiPrefix(bytes, len){
  let s = '';
  for(let i = 0; i < len && i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return s;
}

function bytesEqual(a, b){
  if(a === b) return true;
  if(!a || !b || a.length !== b.length) return false;
  for(let i = 0; i < a.length; i++) if(a[i] !== b[i]) return false;
  return true;
}

function parseVersion(bytes){
  const b = new Uint8Array(bytes);
  if(b.length < 3) return null;
  return `${b[0]}.${b[1]}.${b[2]}`;
}

function parseSerial(bytes){
  const b = new Uint8Array(bytes);
  if(b.length < 4) return null;
  return (((b[0] << 24) >>> 0) + (b[1] << 16) + (b[2] << 8) + b[3]);
}

async function sha256Hex(bytes){
  if(!bytes || bytes.length === 0) return null;
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return toHex(digest);
}

const PUBLIC_READER_DISCOVERY=Symbol('Public reader discovery');
const secureReaders=new Map();

async function withPivSession(expectedSerial, fn, {exclusive=false,trace,discovery,onReader,presence=false}={}){
  const enumerate=discovery===PUBLIC_READER_DISCOVERY;
  const devices=[],attachedSerials=new Set();
  if(!global.navigator?.smartCard){
    throw Error('Web Smart Card API (navigator.smartCard) is not available in this browser build.');
  }
  const ctx = await global.navigator.smartCard.establishContext();
  const readers = await ctx.listReaders();
  if(!readers.length) throw Error('No PC/SC smart card readers detected.');
  const preferred=presence?secureReaders.get(expectedSerial):null;
  const ordered = [...readers].sort((a,b)=>
   Number(b===preferred)-Number(a===preferred)||Number(/yubikey/i.test(b))-Number(/yubikey/i.test(a)));

  let lastError = null;
  for(const reader of ordered){
    let conn = null;
    let secured = null;
    let pivSelected = false;
    let operationStarted = false;
    try{
      const opened = await ctx.connect(reader, exclusive?'exclusive':'shared', {preferredProtocols:['t1','t0']});
      conn = opened.connection;
      const st = await conn.status();
      let result;
      let matched = true;
      const operate=async()=>{
        // Establish manufacturer trust before PIV selection or any PIN/private
        // operation. The wrapper renews SCP on the later CTAP applet SELECT.
        // Raw connection ownership stays here for transaction/disconnect APIs.
        // Expose only transmit to the channel and trace command headers only.
        const raw=trace?{transmit:apdu=>trace(conn,apdu)}:conn;
        if(!global.SequoiaSecureChannel && global.document?.getElementById('secure-yubikey-connection'))throw Error('Secure-channel policy is not ready');
        try{secured = await global.SequoiaSecureChannel?.acquire(raw,{quiet:presence});}
        catch(error){
          if(error.code!=='SCP_UNTRUSTED_DEVICE_CERTIFICATE'||
             !expectedSerial||ordered.length<2||presence||enumerate)throw error;
          // A non-PIV device may fail before SCP even reaches applet selection.
          // A public SELECT can only exclude a reader that explicitly reports
          // no PIV applet; it never authenticates a reader or authorizes a PIN.
          let response;
          try{response=splitSw(await raw.transmit(buildSelectPivApdu()));}catch{throw error;}
          if(response.sw1!==0x6a||response.sw2!==0x82||response.data.length)throw error;
          lastError=error;matched=false;return 'leave';
        }
        if(presence&&!secured?.authenticated)throw Error('SCP11b presence verification unavailable.');
        const channel = secured?.connection || raw;
        const sel = await transmitChained(channel, buildSelectPivApdu());
        if(sel.sw !== 0x9000) throw Error('SELECT PIV failed: SW=0x' + sel.sw.toString(16));
        pivSelected = true;
        const ver = presence?null:await transmitChained(channel,new Uint8Array([0x00,0xFD,0x00,0x00]));
        const version = ver?.sw===0x9000?parseVersion(ver.data):null;
        const ser = await transmitChained(channel, new Uint8Array([0x00,0xF8,0x00,0x00]));
        const serial = ser.sw===0x9000&&ser.data.length===4?String(parseSerial(ser.data)):null;
        if(serial){
          if(secured?.authenticated)secureReaders.set(serial,reader);
          attachedSerials.add(serial);
          onReader?.(serial);
        }
        if(expectedSerial && serial !== String(expectedSerial)){
          matched = false;
          return 'leave';
        }
        operationStarted = true;
        result = await fn(channel, {reader, allReaders: readers, activeProtocol: opened.activeProtocol, state: st.state, atr: toHex(st.answerToReset), version, serial});
        return 'leave';
      };
      // An exclusive handle already owns the reader. Avoid a nested PC/SC
      // transaction for certificate signing on browsers whose transaction
      // cleanup can otherwise wait indefinitely on the pending transmit.
      if(exclusive)await operate();
      else await conn.startTransaction(operate);
      if(matched){
        if(!enumerate)return result;
        if(result)devices.push(result);
      }
    }catch(e){
      lastError = e;
      // Never scan another reader or obscure an error after selecting the
      // requested device: PIN rejection/private operations must not be retried.
      if(!presence&&!enumerate&&(global.SequoiaSecureChannel?.isRequired() || operationStarted || (pivSelected && !expectedSerial)))throw e;
    }finally{
      secured?.close();
      if(conn){ try{ await conn.disconnect('leave'); }catch(_){} }
    }
  }
  if(enumerate&&devices.length)return devices;
  if(expectedSerial){
    const error=Error('Authenticator SN# '+expectedSerial+' not found.');
    // Only complete public discovery can offer an alternative. In particular,
    // a channel failure or a private-operation error is never a missing key.
    if(!lastError){
      error.code='YUBIKEY_NOT_FOUND';
      error.expectedSerial=String(expectedSerial);
      error.attachedSerials=[...attachedSerials];
    }
    throw error;
  }
  throw lastError || Error('No compatible YubiKey PIV reader found.');
}

// Only SELECT and GET SERIAL run inside the authenticated applet session.
async function verifyVaultKeyPresence(serial){
  if(typeof serial!=='string'||!/^[1-9][0-9]{0,9}$/.test(serial)||
     global.SequoiaSecureChannel?.isRequired()!==true)return false;
  return withPivSession(serial,async()=>Date.now(),{presence:true});
}

async function listYubiKeys(){
  if(global.SequoiaSecureChannel?.isRequired()){
    // Authenticate each reader independently. Discovery may skip a failed
    // public probe; selected-device operations retain their fail-closed path.
    return withPivSession(null,async(_conn,{reader,serial,version})=>{
      if(!/^[1-9][0-9]{0,9}$/.test(serial||''))return null;
      return {reader,serial,version};
    },{discovery:PUBLIC_READER_DISCOVERY});
  }
  if(!global.navigator?.smartCard){
    throw Error('Web Smart Card API (navigator.smartCard) is not available in this browser build.');
  }
  const ctx = await global.navigator.smartCard.establishContext();
  const readers = await ctx.listReaders();
  const devices = [];
  for(const reader of readers){
    let conn = null;
    try{
      const opened = await ctx.connect(reader, 'shared', {preferredProtocols:['t1','t0']});
      conn = opened.connection;
      await conn.startTransaction(async()=>{
        const sel = await transmitChained(conn, buildSelectPivApdu());
        if(sel.sw !== 0x9000) return 'leave';
        const ver = await transmitChained(conn, new Uint8Array([0x00,0xFD,0x00,0x00]));
        const ser = await transmitChained(conn, new Uint8Array([0x00,0xF8,0x00,0x00]));
        if(ser.sw === 0x9000){
          devices.push({
            reader,
            serial: String(parseSerial(ser.data)),
            version: ver.sw === 0x9000 ? parseVersion(ver.data) : null,
          });
        }
        return 'leave';
      });
    }catch(_){
      // Ignore non-PIV readers when enumerating YubiKeys.
    }finally{
      if(conn){ try{ await conn.disconnect('leave'); }catch(_){} }
    }
  }
  return devices;
}

// Beta0 reports absent PIV slots with unprotected error words. Use positive,
// MAC-verified evidence from its shared-storage index instead. YubiKit assigns
// records 1 and 2 to PIV. Require exactly the factory F9 key and certificate,
// whose presence is independently verified on the same authenticated card.
function assertBeta0FactoryPivStorage(data){
  if(data.length!==32||data[0]!==1||data[1]!==30)
    throw Error('Unrecognized Beta0 storage inventory.');
  const view=new DataView(data.buffer,data.byteOffset,data.byteLength),ids=new Set();
  for(let i=2;i<data.length;i+=5){
    const id=data[i],objects=view.getUint16(i+1);
    if(id>5||ids.has(id))throw Error('Unrecognized Beta0 storage inventory.');
    ids.add(id);
    if((id===1||id===2)&&objects!==1)
      throw Error('YubiKey is not empty: PIV contains more than the factory attestation entries.');
  }
}

async function readProvisioningInventory(conn,info){
  if(!global.SequoiaSecureChannel?.isRequired()||!conn.authenticatedDevice)
    throw Error('Provisioning inventory requires authenticated SCP11b.');
  const readBeta=info.version==='0.0.1';
  const device=readBeta?await readProvisioningManagement(conn,info):info;
  if(device.beta0){
    // readProvisioningManagement leaves Management selected. Read the index
    // here, then select PIV and authenticate it again before returning.
    const result=await transmitChained(conn,new Uint8Array([0,0x30,0,0]));
    if(result.sw!==0x9000)throw Error('Authenticated Beta0 storage inventory is unavailable.');
    assertBeta0FactoryPivStorage(result.data);
  }
  if(readBeta)await reselectProvisioningPiv(conn,info);
  if(device.beta0){
    const key=await transmitChained(conn,buildGetMetadataApdu(0xf9));
    const certificate=await readPivDataObject(conn,0x5fff01);
    if(key.sw!==0x9000||!parseSlotMetadata(key.data).publicKeyBytes.length||!certificate?.length)
      throw Error('Could not verify both factory PIV attestation entries.');
    return {version:device.version,factoryPivStorage:true,slots:ALL_24_SLOTS.map(({hex})=>({slot:hex,keyPresent:false,certificatePresent:false}))};
  }
  const slots=[];
  for(const slot of ALL_24_SLOTS){
    const meta=await transmitChained(conn,buildGetMetadataApdu(slot.id));
    if(![0x9000,0x6a88,0x6a82].includes(meta.sw))throw Error('Slot inspection failed: '+slot.hex);
    const objectId=({'9a':0x5fc105,'9c':0x5fc10a,'9d':0x5fc10b,'9e':0x5fc101})[slot.hex]??(0x5fc10d+slot.id-0x82);
    const cert=await readPivDataObject(conn,objectId);
    slots.push({slot:slot.hex,keyPresent:meta.sw===0x9000,certificatePresent:cert!==null});
  }
  return {version:device.version,slots};
}

// Read twice in one PC/SC transaction, then independently recheck within
// the separate transaction that performs the reviewed management writes.
async function inspectEmptyPivCandidate(serial=null){
  return withPivSession(serial,async(conn,info)=>{
    if(!info.serial)throw Error('The inserted key has no readable serial.');
    const first=await readProvisioningInventory(conn,info),second=await readProvisioningInventory(conn,info);
    if(JSON.stringify(first)!==JSON.stringify(second))throw Error('PIV slots changed during discovery.');
    return {serial:info.serial,...first};
  });
}

async function readPinRetries(conn){
  const meta = await transmitChained(conn, buildGetMetadataApdu(0x80));
  if(meta.sw !== 0x9000) throw Error('Failed to read PIV PIN retries: SW=0x' + meta.sw.toString(16));
  return parsePinMetadata(meta.data);
}

async function hardwareAuditViaSmartCard(identity){
  const serial=identity?.serial;
  if(!serial||!Array.isArray(identity.slots)||!identity.slots.length)
    throw Error('Hardware audit requires an authenticated hardware mapping.');
  const keys=new Map(identity.slots.map(key=>[key.slot,key.publicKeySha256]));
  const mapped=ALL_24_SLOTS.filter(slot=>keys.has(slot.hex));
  if(mapped.length!==identity.slots.length)throw Error('Invalid hardware audit mapping.');
  return withPivSession(serial,async (conn,info)=>{
    // An unprotected error is not evidence that a slot is empty. Read only
    // mapped slots and require positive metadata for every expected key.
    const read=async()=>{
      const slots=[];
      for(const {id,hex} of mapped){
        const response=await transmitChained(conn,buildGetMetadataApdu(id));
        if(response.sw!==0x9000)throw Error('Mapped audit slot '+hex+' could not be read.');
        const parsed=parseSlotMetadata(response.data);
        const publicKeySha256=await sha256Hex(pivMetadataToSpki(parsed));
        if(publicKeySha256!==keys.get(hex))throw Error('Mapped audit key differs in slot '+hex+'.');
        slots.push({slot:hex,publicKeySha256,algorithm:parsed.algorithm,origin:parsed.origin,
          pinPolicy:parsed.pinPolicy,touchPolicy:parsed.touchPolicy});
      }
      return slots;
    };
    const beforePin=await readPinRetries(conn);
    const first=await read(),second=await read();
    const afterPin=await readPinRetries(conn);
    if(JSON.stringify(first)!==JSON.stringify(second)||
       beforePin.remaining!==afterPin.remaining||beforePin.maximum!==afterPin.maximum)
      throw Error('Hardware changed during audit.');
    const backendId=new TextEncoder().encode('web-smartcard-pcsc:'+info.reader+':'+(info.version||''));
    return {
      format:'sequoia-iwa-hardware-audit',version:2,
      identity:{serial,bundleHash:identity.bundleHash,fingerprint:identity.fingerprint,
        certificateHash:identity.certificateHash,email:identity.email},
      slots:first,pinRetries:beforePin,backendHash:await sha256Hex(backendId),
    };
  });
}

async function verifyPinOnConnection(conn, pinStr){
  const pinBytes = new TextEncoder().encode(pinStr);
  let apdu;
  try{
    apdu = buildVerifyPinApdu(pinBytes);
    const res = splitSw(await conn.transmit(apdu));
    const sw = (res.sw1 << 8) | res.sw2;
    if(sw === 0x9000) return;
    if((sw & 0xFFF0) === 0x63C0){
      const left = sw & 0x0F;
      throw Error(`Incorrect PIV PIN (${left} ${left === 1 ? 'retry' : 'retries'} remaining).`);
    }
    if(sw === 0x6983) throw Error('PIV PIN is blocked.');
    throw Error('PIV PIN verification failed: SW=0x' + sw.toString(16));
  }finally{
    pinBytes.fill(0);
    apdu?.fill(0);
  }
}

// Compare every manifest key again inside the transaction that submits the
// PIN. This closes the device/key-swap gap between public preparation and use.
async function checkLiveKeys(conn, identity){
  if(!identity?.serial || !Array.isArray(identity.slots) || !identity.slots.length) throw Error('Authenticated hardware mapping required.');
  for(const key of identity.slots){
    const meta=await transmitChained(conn,buildGetMetadataApdu(parseInt(key.slot,16)));
    if(meta.sw!==0x9000 || await sha256Hex(pivMetadataToSpki(parseSlotMetadata(meta.data)))!==key.publicKeySha256)
      throw Error('Live public key differs from authenticated manifest; PIN not submitted.');
  }
}

// Certificate provisioning supplies a reviewed key hash for each slot and a
// precomputed protocol-specific digest or external mu. One PIN is reused
// within the operation and the live public mapping is checked before VERIFY.
async function signProvisioningComponents(identity,components,promptPin,guard,beforeSign,onStall){
  const allowed={0xe3:{tag:0x88,input:64,output:3309},0xe0:{tag:0x81,input:64,output:64},
    0x14:{tag:0x81,input:48,output:null}};
  if(typeof guard!=='function'||!Array.isArray(components)||components.length<1||components.length>2||
     new Set(components.map(c=>c.slot)).size!==components.length)
    throw Error('Invalid reviewed certificate signing operation.');
  for(const c of components){
    const policy=allowed[c.algorithm];
    if(!policy||!(c.input instanceof Uint8Array)||c.input.length!==policy.input||
       !identity.slots.some(k=>k.slot===c.slot))throw Error('Invalid certificate signing component.');
  }
  // Check the serial and expected public keys before the PIN prompt, then
  // release PC/SC. Reopen and recheck under a fresh SCP session after entry.
  // Human input must not leave a browser-owned transaction idle.
  await withPivSession(identity.serial,conn=>checkLiveKeys(conn,identity));
  await guard();
  const detail=components.map(c=>c.slot.toUpperCase()+' ('+ALGO_NAMES[c.algorithm]+')').join(' + ');
  const pin=await promptPin({title:'PIV PIN — Issue certificate',
    detail:'YubiKey · SN# '+identity.serial+' · '+detail+'. Touch if requested.'});
  await guard();
  let signing=false,lastFrame;
  // Keep the connection and operation lock held while transmit is pending.
  // Web Smart Card cannot cancel an in-flight SCardTransmit. A timer can
  // explain the stall, but must not make another PIN or sign attempt possible.
  async function trace(conn,apdu){
    if(!signing)return conn.transmit(apdu);
    const instruction=apdu[1]===0x87?'GENERAL AUTHENTICATE':apdu[1]===0xc0?'GET RESPONSE':'card command';
    const count=lastFrame?(lastFrame.count+1):1;
    const started=performance.now();
    lastFrame={instruction,count,started,status:null};
    const timer=setTimeout(()=>onStall?.({instruction,count}),20000);
    try{
      const response=await conn.transmit(apdu),result=splitSw(response);
      lastFrame.status=((result.sw1<<8)|result.sw2).toString(16).padStart(4,'0').toUpperCase();
      return response;
    }finally{clearTimeout(timer);}
  }
  return withPivSession(identity.serial,async conn=>{
    await checkLiveKeys(conn,identity);
    const touchPolicies=new Map();
    for(const c of components){
      const r=await transmitChained(conn,buildGetMetadataApdu(parseInt(c.slot,16)));
      const meta=r.sw===0x9000?parseSlotMetadata(r.data):null;
      if(meta?.algorithmId!==c.algorithm)throw Error('Certificate signature slot algorithm changed.');
      touchPolicies.set(c.slot,meta.touchPolicy);
    }
    const results=[];
    for(const c of components){
      await guard();
      await verifyPinOnConnection(conn,pin);
      await beforeSign?.({slot:c.slot,algorithm:ALGO_NAMES[c.algorithm],touchPolicy:touchPolicies.get(c.slot)});
      await guard();
      const policy=allowed[c.algorithm];
      // Report only the slot and elapsed command time, never the PIN, APDU
      // body or key material. Timing helps distinguish a timeout from denial.
      const started=performance.now();
      let response;
      signing=true;lastFrame=null;
      try{
        response=await transmitCommandChained(conn,0x87,c.algorithm,parseInt(c.slot,16),
          buildGeneralAuthenticateData(policy.tag,c.input));
      }catch(error){
        const frame=lastFrame;
        const transport=frame?' ['+frame.instruction+' frame '+frame.count+', '+
          Math.round(performance.now()-frame.started)+' ms, '+(frame.status?'SW='+frame.status:'no response')+']':'';
        throw Error(error.message+' [PIN verified; signing command '+Math.round(performance.now()-started)+' ms]'+transport,{cause:error});
      }finally{signing=false;}
      if(response.sw!==0x9000)throw Error('Certificate signature failed in slot '+c.slot.toUpperCase()+' (SW='+response.sw.toString(16)+').');
      const signature=parseGeneralAuthenticateResponse(response.data);
      if(policy.output!==null?signature.length!==policy.output:
         signature.length<8||signature.length>104||signature[0]!==0x30)
        throw Error('Invalid certificate signature response.');
      results.push(signature);
    }
    return results;
  },{exclusive:true,trace});
}

// Dedicated SSH operation: fixed slots and transcript lengths; no provisioning.
async function signSshComponents(identity,components,promptPin,guard,beforeSign,onStall){
  const allowed={0xe2:{tag:0x88,input:64,output:2420},0xe0:{tag:0x81,input:127,output:64}};
  if(typeof guard!=='function'||!Array.isArray(components)||components.length!==2||
     new Set(components.map(c=>c.slot)).size!==components.length)
    throw Error('Invalid reviewed SSH signing operation.');
  for(const c of components){
    const policy=allowed[c.algorithm];
    if(!policy||!(c.input instanceof Uint8Array)||c.input.length!==policy.input||
       !identity.slots.some(k=>k.slot===c.slot)||c.slot!==(c.algorithm===0xe2?'8c':'8d'))throw Error('Invalid SSH signing component.');
  }
  // Check the serial and expected public keys before the PIN prompt, then
  // release PC/SC. Reopen and recheck under a fresh SCP session after entry.
  // Human input must not leave a browser-owned transaction idle.
  await withPivSession(identity.serial,conn=>checkLiveKeys(conn,identity));
  await guard();
  const detail=components.map(c=>c.slot.toUpperCase()+' ('+ALGO_NAMES[c.algorithm]+')').join(' + ');
  const pin=await promptPin({title:'PIV PIN — SSH authentication',
    detail:'YubiKey · SN# '+identity.serial+' · '+detail+'. Touch if requested.'});
  await guard();
  let signing=false,lastFrame;
  // Keep the connection and operation lock held while transmit is pending.
  // Web Smart Card cannot cancel an in-flight SCardTransmit. A timer can
  // explain the stall, but must not make another PIN or sign attempt possible.
  async function trace(conn,apdu){
    if(!signing)return conn.transmit(apdu);
    const instruction=apdu[1]===0x87?'GENERAL AUTHENTICATE':apdu[1]===0xc0?'GET RESPONSE':'card command';
    const count=lastFrame?(lastFrame.count+1):1;
    const started=performance.now();
    lastFrame={instruction,count,started,status:null};
    const timer=setTimeout(()=>onStall?.({instruction,count}),20000);
    try{
      const response=await conn.transmit(apdu),result=splitSw(response);
      lastFrame.status=((result.sw1<<8)|result.sw2).toString(16).padStart(4,'0').toUpperCase();
      return response;
    }finally{clearTimeout(timer);}
  }
  return withPivSession(identity.serial,async conn=>{
    await checkLiveKeys(conn,identity);
    const touchPolicies=new Map();
    for(const c of components){
      const r=await transmitChained(conn,buildGetMetadataApdu(parseInt(c.slot,16)));
      const meta=r.sw===0x9000?parseSlotMetadata(r.data):null;
      if(meta?.algorithmId!==c.algorithm)throw Error('SSH signature slot algorithm changed.');
      touchPolicies.set(c.slot,meta.touchPolicy);
    }
    const results=[];
    for(const c of components){
      await guard();
      await verifyPinOnConnection(conn,pin);
      await beforeSign?.({slot:c.slot,algorithm:ALGO_NAMES[c.algorithm],touchPolicy:touchPolicies.get(c.slot)});
      await guard();
      const policy=allowed[c.algorithm];
      // Report only the slot and elapsed command time, never the PIN, APDU
      // body or key material. Timing helps distinguish a timeout from denial.
      const started=performance.now();
      let response;
      signing=true;lastFrame=null;
      try{
        response=await transmitCommandChained(conn,0x87,c.algorithm,parseInt(c.slot,16),
          buildGeneralAuthenticateData(policy.tag,c.input));
      }catch(error){
        const frame=lastFrame;
        const transport=frame?' ['+frame.instruction+' frame '+frame.count+', '+
          Math.round(performance.now()-frame.started)+' ms, '+(frame.status?'SW='+frame.status:'no response')+']':'';
        throw Error(error.message+' [PIN verified; signing command '+Math.round(performance.now()-started)+' ms]'+transport,{cause:error});
      }finally{signing=false;}
      if(response.sw!==0x9000)throw Error('SSH signature failed in slot '+c.slot.toUpperCase()+' (SW='+response.sw.toString(16)+').');
      const signature=parseGeneralAuthenticateResponse(response.data);
      if(policy.output!==null?signature.length!==policy.output:
         signature.length<8||signature.length>104||signature[0]!==0x30)
        throw Error('Invalid SSH signature response.');
      results.push(signature);
    }
    return results;
  },{exclusive:true,trace});
}

async function signDigestViaSmartCard(request, identity, promptPin){
  const serial = identity?.serial ? String(identity.serial) : null;
  const digestBytes = fromBase64(request.digest);
  const muBytes = fromBase64(request.mu);
  if(muBytes.length!==64)throw Error('ML-DSA external mu required.');
  if(digestBytes.length !== 64) throw Error('Exactly one 64-byte SHA-512 digest required.');

  return withPivSession(serial, async(conn)=>{
    await checkLiveKeys(conn,identity);
    const meta9c = await transmitChained(conn, buildGetMetadataApdu(0x9C));
    if(meta9c.sw !== 0x9000) throw Error('Signing slot 9c metadata unavailable: SW=0x' + meta9c.sw.toString(16));
    const alg9c = parseSlotMetadata(meta9c.data).algorithmId;
    const meta84 = await transmitChained(conn, buildGetMetadataApdu(0x84));
    if(meta84.sw !== 0x9000) throw Error('Signing slot 84 metadata unavailable: SW=0x' + meta84.sw.toString(16));
    const alg84 = parseSlotMetadata(meta84.data).algorithmId;
    if(alg9c !== 0xE3 || alg84 !== 0xE0) throw Error('Unable to determine PIV signing slot algorithms.');

    // Authenticate the device/channel and live key before asking for its PIN.
    const pin = await promptPin({
      title: 'PIV PIN — Sign message',
      detail: `YubiKey · SN# ${serial || '(connected)'} · slots 9C (ML-DSA-65) + 84 (Ed25519). Touch if requested.`,
    });

    await verifyPinOnConnection(conn, pin);

    const ga84 = await transmitCommandChained(conn, 0x87, alg84, 0x84, buildGeneralAuthenticateData(0x81, digestBytes));
    if(ga84.sw !== 0x9000) throw Error('Ed25519 PIV sign (slot 84) failed: SW=0x' + ga84.sw.toString(16));
    const ed25519 = parseGeneralAuthenticateResponse(ga84.data);

    // PIN Always applies to each component; reuse only this operation's PIN.
    await verifyPinOnConnection(conn, pin);
    const ga9c = await transmitCommandChained(conn, 0x87, alg9c, 0x9C, buildGeneralAuthenticateData(0x88, muBytes));
    if(ga9c.sw !== 0x9000) throw Error('ML-DSA-65 PIV sign (slot 9c) failed: SW=0x' + ga9c.sw.toString(16));
    const mldsa65 = parseGeneralAuthenticateResponse(ga9c.data);

    return {
      requestId: request.requestId,
      hashAlgorithm: 10,
      signingFingerprint: request.signingFingerprint,
      digest: request.digest,
      ed25519: toBase64(ed25519),
      mldsa65: toBase64(mldsa65),
    };
  });
}

async function decapsulateComponentsViaSmartCard(request, identity, promptPin, {vaultProgress, vaultUnlock=false}={}){
  const serial = identity?.serial ? String(identity.serial) : null;
  const mlkemCt = fromBase64(request.mlkemCiphertext);
  const x25519Eph = fromBase64(request.x25519Ephemeral);
  if(mlkemCt.length !== 1088) throw Error('Invalid ML-KEM-768 ciphertext size.');
  if(x25519Eph.length !== 32 || !x25519Eph.some(b=>b !== 0)) throw Error('Invalid X25519 ephemeral public key.');


  return withPivSession(serial, async(conn)=>{
    // Vault authorization is bound to exactly these two recipient components.
    // Ordinary message operations retain the full identity manifest check.
    if(vaultUnlock){
      const slots=identity.slots;
      if(!Array.isArray(slots)||slots.length!==2||slots[0].slot!=='9d'||slots[1].slot!=='85')
        throw Error('Missing enrolled Level 3 vault decryption slots; PIN not submitted.');
    }else await checkLiveKeys(conn,identity);
    const read=async (slot,algorithm)=>{
      const hex=slot.toString(16);
      vaultProgress?.({stage:'slot',slot:hex});
      const response=await transmitChained(conn,buildGetMetadataApdu(slot));
      if(response.sw!==0x9000)throw Error('Decryption slot '+hex+' metadata unavailable; PIN not submitted.');
      const parsed=parseSlotMetadata(response.data);
      if(parsed.algorithmId!==algorithm)throw Error('Unexpected decryption algorithm in slot '+hex+'; PIN not submitted.');
      if(vaultUnlock&&await sha256Hex(pivMetadataToSpki(parsed))!==identity.slots.find(key=>key.slot===hex).publicKeySha256)
        throw Error('Live vault key differs from the enrolled recipient in slot '+hex+'; PIN not submitted.');
      vaultProgress?.({stage:'slot-verified',slot:hex});
      return algorithm;
    };
    const alg9d=await read(0x9d,0xe6),alg85=await read(0x85,0xe1);

    // Authenticate the device/channel and live key before asking for its PIN.
    const pin = await promptPin({
      title: 'PIV PIN — Decrypt',
      detail: `YubiKey · SN# ${serial || '(connected)'} · slots 9D (ML-KEM-768) + 85 (X25519). Touch if requested.`,
    });

    await verifyPinOnConnection(conn, pin);

    const ga9d = await transmitCommandChained(conn, 0x87, alg9d, 0x9D, buildGeneralAuthenticateData(0x86, mlkemCt));
    if(ga9d.sw !== 0x9000) throw Error('ML-KEM-768 PIV decapsulate (slot 9d) failed: SW=0x' + ga9d.sw.toString(16));
    const mlkemShare = parseGeneralAuthenticateResponse(ga9d.data);
    if(mlkemShare.length !== 32) throw Error('Incorrect ML-KEM-768 shared secret length.');

    await verifyPinOnConnection(conn, pin);
    const ga85 = await transmitCommandChained(conn, 0x87, alg85, 0x85, buildGeneralAuthenticateData(0x85, x25519Eph));
    if(ga85.sw !== 0x9000) throw Error('X25519 PIV ECDH (slot 85) failed: SW=0x' + ga85.sw.toString(16));
    const x25519Share = parseGeneralAuthenticateResponse(ga85.data);
    if(x25519Share.length !== 32 || !x25519Share.some(b=>b !== 0)){
      throw Error('Rejected invalid or all-zero X25519 shared secret.');
    }

    return {
      requestId: request.requestId,
      cipherHash: request.cipherHash,
      recipientKey: request.recipientKey,
      mlkemCiphertext: request.mlkemCiphertext,
      x25519Ephemeral: request.x25519Ephemeral,
      // Use the same component-response schema as the native adapter. WASM
      // rejects unknown/missing fields before combining, and the coordinator
      // drops these exact Secret-named properties after worker handoff.
      mlkemSecret: toBase64(mlkemShare),
      x25519Secret: toBase64(x25519Share),
    };
  },{onReader:found=>vaultProgress?.({stage:'found',serial:found})});
}

// The index digest authenticates transport consistency. Callers also verify
// the bundle signature and match the public material before private operations.
async function readCompressedPublicBundle(conn, observed){
  const manifest = await readPivDataObject(conn, PRIMARY_BUNDLE_BANK);
  if(!manifest) throw Error('Current public bundle absent on YubiKey.');
  if(manifest.length !== 52 || asciiPrefix(manifest, 8) !== 'PQMIDX01'){
    throw Error('Invalid public bundle index on YubiKey.');
  }
  const generation = readU64BeNumber(manifest, 8);
  const size = readU32Be(manifest, 16);
  if(generation < 1 || size < 1 || size > MAX_PUBLIC_BUNDLE){
    throw Error('Public bundle index limits exceeded.');
  }
  const expectedDigest = toHex(manifest.subarray(20, 52));
  observed?.set(PRIMARY_BUNDLE_BANK, manifest);
  const chunks = [];
  const count = Math.ceil(size / 2048);
  for(let i = 0; i < count; i++){
    const tag = PRIMARY_BUNDLE_BANK + 1 + i;
    const chunk = await readPivDataObject(conn, tag);
    if(!chunk) throw Error('Incomplete current public bundle on YubiKey.');
    const expectedLen = 20 + Math.min(2048, size - i * 2048);
    if(chunk.length !== expectedLen || asciiPrefix(chunk, 8) !== 'PQMCHK01'){
      throw Error('Invalid public bundle chunk on YubiKey.');
    }
    if(readU64BeNumber(chunk, 8) !== generation || readU32Be(chunk, 16) !== i){
      throw Error('Stale public bundle chunk on YubiKey.');
    }
    chunks.push(chunk.subarray(20));
    observed?.set(tag, chunk);
  }
  const bundleBytes = concatBytes(...chunks);
  const actualDigest = await sha256Hex(bundleBytes);
  if(actualDigest !== expectedDigest){
    throw Error('Public bundle transport digest mismatch.');
  }
  if(asciiPrefix(bundleBytes, 8) !== 'PQMZIP01'){
    throw Error('Current compressed public bundle (PQMZIP01) required.');
  }
  return {generation, bundle:toBase64(bundleBytes)};
}

async function readLevel3VaultBundle(serial, progress){
  return withPivSession(serial,async conn=>{
    progress?.({stage:'bundle',serial});
    return readCompressedPublicBundle(conn);
  },{onReader:found=>progress?.({stage:'found',serial:found})});
}

// Signed-bundle callers use a separate entry point. A missing inspector, or
// a caller with a stale method signature, must never select the full-slot probe.
async function readMappedBundleViaSmartCard(serial, inspectBundle){
  if(typeof inspectBundle!=='function')throw Error('Signed-bundle inspection is required.');
  return readPublicSnapshot(serial,inspectBundle);
}

async function readPublicSnapshotViaSmartCard(serial){
  if(arguments.length!==1)throw Error('Use the mapped-bundle reader for signed bundle checks.');
  return readPublicSnapshot(serial);
}

async function readPublicSnapshot(serial, inspectBundle){
  return withPivSession(serial || null, async(conn, info)=>{
    const observed = new Map();
    const stored = inspectBundle ? await readCompressedPublicBundle(conn, observed) : null;

    // Identity restore verifies the signed manifest first, then reads every
    // mapped key twice. Avoid unrelated empty beta slots without treating an
    // unauthenticated SCP error as evidence that a slot is empty.
    let snapshotSlots=ALL_24_SLOTS;
    if(inspectBundle){
      if(!stored)throw Error('Mapped snapshot requires a public bundle');
      const verified=await inspectBundle(stored.bundle);
      if(!verified.bundleSignatureVerified||verified.serial!==String(info.serial)||!verified.slots?.length)throw Error('Invalid signed slot manifest');
      const ids=verified.slots.map(s=>s.slot);
      if(new Set(ids).size!==ids.length||ids.some(id=>!ALL_24_SLOTS.some(s=>s.hex===id)))throw Error('Invalid mapped slots');
      snapshotSlots=ALL_24_SLOTS.filter(s=>ids.includes(s.hex));
    }
    const readSlotsOnce = async()=>{
      const out = [];
      for(const slot of snapshotSlots){
        const meta = await transmitChained(conn, buildGetMetadataApdu(slot.id));
        if(meta.sw === 0x6A88 || meta.sw === 0x6A82){
          out.push({slot: slot.hex, publicKeySha256: null});
        }else if(meta.sw === 0x9000){
          const parsed = parseSlotMetadata(meta.data);
          let spki;
          try{ spki = pivMetadataToSpki(parsed); }
          catch(_){ spki = parsed.publicKeyBytes; }
          out.push({slot: slot.hex, publicKeySha256: spki.length ? await sha256Hex(spki) : null});
        }else{
          throw Error(`Slot ${slot.hex} metadata read failed: SW=0x${meta.sw.toString(16)}`);
        }
      }
      return out;
    };

    const firstSlots = await readSlotsOnce();

    // Double-read observed objects and selected slots, then confirm the serial.
    for(const [tag, expected] of observed){
      const again = await readPivDataObject(conn, tag);
      if(!bytesEqual(again, expected)) throw Error('Public bundle changed while reading.');
    }
    const secondSlots = await readSlotsOnce();
    if(JSON.stringify(firstSlots) !== JSON.stringify(secondSlots)){
      throw Error('Public keys changed while reading.');
    }
    const ser2 = await transmitChained(conn, new Uint8Array([0x00,0xF8,0x00,0x00]));
    if(ser2.sw !== 0x9000 || String(parseSerial(ser2.data)) !== String(info.serial)){
      throw Error('Device changed during public snapshot.');
    }

    const reply = {
      format: 'sequoia-iwa-public-snapshot',
      version: inspectBundle ? 2 : 1,
      serial: String(info.serial),
      slots: firstSlots,
      warnings: [],
    };
    if(stored){
      reply.bundle = stored.bundle;
      reply.generation = stored.generation;
    }
    return reply;
  });
}

async function readClassicalVaultSlots(conn, serial, preferredSlot=null){
  const found = [];
  // Enrollment needs one wrapping key, not a full inventory. Once a valid
  // key is found, do not probe unrelated empty slots: some beta firmware
  // returns an un-MACed 6A88 for those, which correctly closes SCP.
  // An explicit slot restricts the probe instead of silently selecting another.
  const candidates=preferredSlot?VAULT_ECDH_SLOTS.filter(s=>s.hex===preferredSlot):VAULT_ECDH_SLOTS;
  if(preferredSlot&&!candidates.length)throw Error('Unsupported PIV vault slot');
  for(const slot of candidates){
    const meta = await transmitChained(conn, buildGetMetadataApdu(slot.id));
    if(meta.sw !== 0x9000) continue;
    const parsed = parseSlotMetadata(meta.data);
    if(parsed.algorithmId !== 0x11 && parsed.algorithmId !== 0x14) continue;
    try{
      const point = extractEcPointFromPivMetadataPub(parsed.publicKeyBytes);
      const spki = ecUncompressedPointToSpki(point, parsed.algorithmId);
      const fingerprint = await sha256Hex(spki);
      found.push({
        serial: serial != null ? String(serial) : '',
        slot: slot.hex,
        algorithm: parsed.algorithmId === 0x11 ? 'ECDH-P256' : 'ECDH-P384',
        public: toBase64(spki),
        fingerprint,
      });
      break; // The authenticated wrapping key is sufficient; preserve SCP.
    }catch(_){
      // Skip slots whose metadata public key cannot be parsed as P-256/P-384.
    }
  }
  return found;
}

// Beta applets may deliberately report 0.0.1. Read the same Management
// version qualifier used by YubiKit, inside a newly authenticated SCP session.
// No configuration writes or serial-to-model lookup table are involved.
function parseVaultDeviceInfo(data,expectedSerial){
  if(!data.length||data[0]!==data.length-1)throw Error('Invalid device information length');
  return vaultDeviceInfoFromFields(parseBerTlv(data.slice(1)),expectedSerial);
}
function vaultDeviceInfoFromFields(fields,expectedSerial){
  if(String(parseSerial(fields.get(2)))!==String(expectedSerial))throw Error('Management serial mismatch');
  let version=parseVersion(fields.get(5));
  const qualifier=fields.get(0x19);
  let beta0=false;
  if(qualifier){
    const q=parseBerTlv(qualifier),type=q.get(2),iteration=q.get(3);
    version=parseVersion(q.get(1));
    beta0=version==='6.0.0'&&type?.length===1&&type[0]===1&&
      iteration?.length===4&&iteration.every(byte=>byte===0);
  }
  if(!version)throw Error('Missing authenticated device version');
  return {serial:String(expectedSerial),version,...(beta0?{beta0:true}:{})};
}
// Management information spans pages on newer devices. Follow TAG_MORE_DATA
// exactly as YubiKit does, retaining authenticated fields across pages. Bound
// the total so a malformed device cannot keep a vault operation running forever.
async function readVaultDeviceInfo(readPage,serial){
  const fields=new Map();let remaining=1;
  for(let page=0;remaining>0;page++){
    if(page>=16)throw Error('Too many device information pages');
    remaining--;
    const data=await readPage(page);
    if(!data.length||data[0]!==data.length-1)throw Error('Invalid device information length');
    const current=parseBerTlv(data.slice(1));
    if(current.has(0x10)){
      const count=current.get(0x10);
      if(count.length!==1)throw Error('Invalid device information page count');
      remaining=count[0];current.delete(0x10);
    }
    for(const [tag,value] of current)fields.set(tag,value);
  }
  return vaultDeviceInfoFromFields(fields,serial);
}
// The beta firmware may answer with an unauthenticated 6982 when a
// private operation is refused. Keep SCP failed closed and treat missed
// touch as a possible cause only after PIN verification has succeeded.
async function level5VaultPrivateCommand(conn, algorithm, slot, tag, input){
  const message = `YubiKey did not authorize vault unlock in slot ${slot.toString(16).toUpperCase()} (SW=6982). If the key flashed and you missed the touch, restart Unlock vault and touch promptly when it flashes.`;
  try{
    const result = await transmitCommandChained(conn,0x87,algorithm,slot,buildGeneralAuthenticateData(tag,input));
    if(result.sw === 0x6982)throw Error(message);
    return result;
  }catch(error){
    if(/^Missing SCP response MAC \(SW=6982\)$/i.test(error.message))
      throw Error(message+' The secure card response could not be authenticated.',{cause:error});
    throw error;
  }
}

// Beta PIV GET VERSION can report 0.0.1. Qualify the storage layout
// using version and release fields read inside the authenticated applet.
async function readProvisioningManagement(conn,info){
  const select=await transmitChained(conn,new Uint8Array([0,0xa4,4,0,8,0xa0,0,0,5,0x27,0x47,0x11,0x17]));
  if(select.sw!==0x9000)throw Error('Management application unavailable.');
  return readVaultDeviceInfo(async page=>{
    const result=await transmitChained(conn,new Uint8Array([0,0x1d,page,0]));
    if(result.sw!==0x9000)throw Error('Device information unavailable.');
    return result.data;
  },info.serial);
}

async function reselectProvisioningPiv(conn,info){
  const piv=await transmitChained(conn,buildSelectPivApdu());
  if(piv.sw!==0x9000)throw Error('Could not establish a new authenticated PIV session.');
  const sameCard=await transmitChained(conn,new Uint8Array([0,0xf8,0,0]));
  if(sameCard.sw!==0x9000||sameCard.data.length!==4||String(parseSerial(sameCard.data))!==String(info.serial))
    throw Error('YubiKey changed during firmware discovery.');
}

// Level 5 vault wrapping uses the native PIV keys independently of OpenPGP.
async function level5VaultKeys(conn){
  const meta = await transmitChained(conn, buildGetMetadataApdu(0x9d));
  if(meta.sw !== 0x9000) throw Error('Vault KEM slot 9D is unavailable.');
  const parsed = parseSlotMetadata(meta.data);
  if(parsed.algorithmId === 0xe6) return null;
  if(parsed.algorithmId !== 0xe7) throw Error('Unsupported vault KEM in slot 9D.');
  const spki = parseBerTlv(parseBerTlv(pivMetadataToSpki(parsed)).get(0x30));
  const bitString = spki.get(3);
  if(bitString?.length !== 1569 || bitString[0] !== 0) throw Error('Invalid ML-KEM-1024 public key.');
  const [ec] = await readClassicalVaultSlots(conn, null, '82');
  if(ec?.algorithm !== 'ECDH-P384') throw Error('Level 5 vault requires P-384 in slot 82.');
  return {kemPublic:toBase64(bitString.slice(1)), ecPublic:ec.public};
}

async function openLevel5VaultViaSmartCard(binding, promptPin){
  if(!/^\d+$/.test(binding.serial)) throw Error('Missing vault YubiKey serial.');
  const ciphertext = fromBase64(binding.kemCiphertext);
  const peer = extractEcUncompressedPointFromSpki(fromBase64(binding.ecEphemeral));
  if(ciphertext.length !== 1568 || peer.length !== 97) throw Error('Invalid Level 5 vault encapsulation.');
  return withPivSession(binding.serial, async conn=>{
    const keys = await level5VaultKeys(conn);
    if(keys?.kemPublic !== binding.kemPublic || keys?.ecPublic !== binding.ecPublic)
      throw Error('Vault public keys changed; PIN not submitted.');
    const pin = await promptPin({
      title:'PIV PIN — Unlock vault (ML-KEM-1024 + P-384)',
      detail:`YubiKey · SN# ${binding.serial} · slots 9D (ML-KEM-1024) + 82 (P-384). Touch if requested.`,
    });
    const derive = async (algorithm, slot, tag, input, length)=>{
      await verifyPinOnConnection(conn, pin);
      const result = await level5VaultPrivateCommand(conn,algorithm,slot,tag,input);
      if(result.sw !== 0x9000) throw Error('Level 5 vault operation failed: SW=0x'+result.sw.toString(16));
      const secret = parseGeneralAuthenticateResponse(result.data);
      if(secret.length !== length || !secret.some(Boolean)){
        secret.fill(0);
        throw Error('Invalid Level 5 vault shared secret.');
      }
      return secret;
    };
    const kem = await derive(0xe7,0x9d,0x86,ciphertext,32);
    try{
      const ec = await derive(0x14,0x82,0x85,peer,48);
      try{return {kemSecret:toBase64(kem),ecSecret:toBase64(ec)};}
      finally{ec.fill(0);}
    }finally{kem.fill(0);}
  });
}

async function readVaultMaterialViaSmartCard(options = {}){
  return withPivSession(options.serial || null, async(conn, info)=>{
    if(options.capabilitiesOnly){
      const selected=await transmitChained(conn,new Uint8Array([0,0xa4,4,0,8,0xa0,0,0,5,0x27,0x47,0x11,0x17]));
      if(selected.sw!==0x9000)throw Error('Management application unavailable');
      return readVaultDeviceInfo(async page=>{
        const read=await transmitChained(conn,new Uint8Array([0,0x1d,page,0]));
        if(read.sw!==0x9000)throw Error('Device information unavailable');
        return read.data;
      },info.serial);
    }
    if(options.level5Only)return level5VaultKeys(conn);
    const preferredSlot = options.slot ? String(options.slot).toLowerCase() : null;
    const classicalSlots = await readClassicalVaultSlots(conn, info.serial, preferredSlot);
    const classical = preferredSlot
      ? (classicalSlots.find(s=>s.slot === preferredSlot) || null)
      : (classicalSlots[0] || null);
    return {
      serial: info.serial != null ? String(info.serial) : '',
      classical,
      classicalSlots,
    };
  });
}

async function ecdhViaSmartCard(request, slotHex, serial, promptPin){
  let targetSlotHex = slotHex || null;
  let targetSerial = serial || null;
  if(!targetSlotHex){
    // Resolve the exact YubiKey + PIV slot matching request.fingerprint (read-only, no PIN).
    const devices = await listYubiKeys();
    const candidates = targetSerial
      ? devices.filter(d=>String(d.serial) === String(targetSerial))
      : devices;
    let matched = null;
    for(const dev of candidates){
      const vm = await readVaultMaterialViaSmartCard({serial: dev.serial});
      const hit = vm.classicalSlots.find(s=>s.fingerprint === request.fingerprint);
      if(hit){ matched = hit; break; }
    }
    if(!matched){
      throw Error('Required classical PIV vault key not found on connected YubiKey (checked slots 9d and 82–95).');
    }
    targetSlotHex = matched.slot;
    targetSerial = matched.serial;
  }
  const slotId = parseInt(targetSlotHex, 16);
  const peerPoint = extractEcUncompressedPointFromSpki(fromBase64(request.peer));
  const algId = peerPoint.length === 65 ? 0x11 : 0x14;

  return withPivSession(targetSerial, async(conn,info)=>{
    const keys=await readClassicalVaultSlots(conn,info.serial,targetSlotHex);
    if(!keys.some(k=>k.slot===targetSlotHex&&k.fingerprint===request.fingerprint&&k.algorithm===(algId===0x11?'ECDH-P256':'ECDH-P384')))
      throw Error('Vault public key changed; PIN not submitted.');
    // Authenticate the device/channel and live key before asking for its PIN.
    const pin = await promptPin({
      title: 'PIV PIN — Unlock vault (ECDH)',
      detail: `YubiKey · SN# ${targetSerial || '(connected)'} · slot ${slotId.toString(16).toUpperCase()} (${algId === 0x11 ? 'ECDH-P256' : 'ECDH-P384'}).`,
    });

    await verifyPinOnConnection(conn, pin);
    const ga = await transmitCommandChained(conn, 0x87, algId, slotId, buildGeneralAuthenticateData(0x85, peerPoint));
    if(ga.sw !== 0x9000) throw Error('PIV ECDH failed: SW=0x' + ga.sw.toString(16));
    const secret = parseGeneralAuthenticateResponse(ga.data);
    return {secret: toBase64(secret), fingerprint: request.fingerprint};
  });
}

async function inspectPivViaSmartCard(options = {}){
  const all24 = Boolean(options.all24);
  return withPivSession(options.serial || null, async(conn, info)=>{
    const report = {...info, pinRetries: null, slots: []};
    try{ report.pinRetries = await readPinRetries(conn); }catch(_){}
    const list = all24 ? ALL_24_SLOTS : LEVEL3_SLOTS;
    for(const slot of list){
      const meta = await transmitChained(conn, buildGetMetadataApdu(slot.id));
      if(meta.sw === 0x6A88 || meta.sw === 0x6A82){
        report.slots.push({slot:slot.hex, role:slot.role||'', present:false});
      }else if(meta.sw === 0x9000){
        const parsed = parseSlotMetadata(meta.data);
        const fullHash = await sha256Hex(parsed.publicKeyBytes);
        report.slots.push({
          slot: slot.hex,
          role: slot.role || '',
          present: true,
          algorithm: parsed.algorithm,
          pinPolicy: parsed.pinPolicy,
          touchPolicy: parsed.touchPolicy,
          origin: parsed.origin,
          publicKeyLen: parsed.publicKeyBytes.length,
          publicKeySha256: fullHash ? fullHash.slice(0, 16) : null,
        });
      }else{
        report.slots.push({slot:slot.hex, role:slot.role||'', present:false, status:'SW=0x' + meta.sw.toString(16)});
      }
    }
    return report;
  });
}

function formatPivReport(r){
  const pinText = r.pinRetries ? ` · PIN retries=${r.pinRetries.remaining}/${r.pinRetries.maximum}` : '';
  const lines = [
    `Web Smart Card (direct macOS PCSC) — read-only`,
    `Reader: ${r.reader} (${r.activeProtocol}, state=${r.state})`,
    `PIV firmware: ${r.version ?? 'unavailable'} · Serial: ${r.serial ?? 'unavailable'}${pinText}`,
    `ATR: ${r.atr}`,
    '',
    'PIV slots:',
  ];
  for(const s of r.slots){
    const label = s.role ? `${s.slot} (${s.role})` : s.slot;
    if(!s.present){
      lines.push(`  ${label}: empty${s.status ? ' [' + s.status + ']' : ''}`);
    }else{
      lines.push(`  ${label}: ${s.algorithm} · ${s.origin} · PIN=${s.pinPolicy} · touch=${s.touchPolicy} · pub=${s.publicKeyLen} B · sha256=${s.publicKeySha256 || '-'}`);
    }
  }
  lines.push('', 'No PIN was requested and no key or slot state was modified.');
  return lines.join('\n');
}

const api = {
  // Shared serial-checked transaction for switching to the FIDO applet.
  withPivSession,
  inspectEmptyPivCandidate,
  readProvisioningInventory,
  readPivDataObject,
  encodeBerLength,
  encodeBerTlv,
  buildSelectPivApdu,
  buildGetMetadataApdu,
  buildVerifyPinApdu,
  buildGeneralAuthenticateData,
  buildChainedApdus,
  splitSw,
  transmitChained,
  transmitCommandChained,
  parseBerTlv,
  parseSlotMetadata,
  parsePinMetadata,
  parseGeneralAuthenticateResponse,
  extractEcUncompressedPointFromSpki,
  extractEcPointFromPivMetadataPub,
  ecUncompressedPointToSpki,
  pivMetadataToSpki,
  buildGetDataApdu,
  parseVersion,
  parseSerial,
  listYubiKeys,
  hardwareAuditViaSmartCard,
  signDigestViaSmartCard,
  signProvisioningComponents,
  signSshComponents,
  decapsulateComponentsViaSmartCard,
  readPublicSnapshotViaSmartCard,
  readMappedBundleViaSmartCard,
  readLevel3VaultBundle,
  verifyVaultKeyPresence,
  readVaultMaterialViaSmartCard,
  openLevel5VaultViaSmartCard,
  parseVaultDeviceInfo,
  readVaultDeviceInfo,
  ecdhViaSmartCard,
  inspectPivViaSmartCard,
  formatPivReport,
};
global.SequoiaSmartCardPiv = api;
if(typeof module !== 'undefined' && module.exports) module.exports = api;

if(typeof document !== 'undefined'){
  const out = document.getElementById('smartcard-results');
  const checkBtn = document.getElementById('smartcard-check');
  const slotsBtn = document.getElementById('smartcard-slots');
  if(out && checkBtn && slotsBtn){
    let busy = false;
    if(!global.navigator?.smartCard){
      out.textContent = 'Web Smart Card API is unavailable in this browser. Launch with --enable-features=IsolatedWebApps,IsolatedWebAppDevMode,SmartCard on macOS Chromium.';
    }
    const wire = (btn, all24) => btn.addEventListener('click', async()=>{
      if(busy) return;
      busy = true;
      out.textContent = all24
        ? 'Reading all 24 PIV slots via navigator.smartCard (read-only)…'
        : 'Checking YubiKey PIV via navigator.smartCard (read-only)…';
      try{
        const report = await inspectPivViaSmartCard({all24});
        out.textContent = formatPivReport(report);
      }catch(e){
        out.textContent = 'STOPPED: ' + (e?.message || String(e));
      }finally{
        busy = false;
      }
    });
    wire(checkBtn, false);
    wire(slotsBtn, true);
  }
}
})(typeof globalThis !== 'undefined' ? globalThis : window);
