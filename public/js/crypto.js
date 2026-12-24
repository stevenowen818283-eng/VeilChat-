// WebCrypto helpers — all encryption happens in the browser.
const enc = new TextEncoder();
const dec = new TextDecoder();

export function b64encode(buf) {
  const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : buf;
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}
export function b64decode(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
export function b64urlEncode(buf) {
  return b64encode(buf).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}

/* ---------- RSA keypair for wrapping chat keys ---------- */
export async function generateKeypair() {
  const kp = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048,
      publicExponent: new Uint8Array([1,0,1]), hash: 'SHA-256' },
    true, ['encrypt','decrypt']
  );
  const pubRaw = await crypto.subtle.exportKey('spki', kp.publicKey);
  const privRaw = await crypto.subtle.exportKey('pkcs8', kp.privateKey);
  return {
    publicKey: kp.publicKey, privateKey: kp.privateKey,
    publicKeyB64: b64encode(pubRaw),
    privateKeyB64: b64encode(privRaw),
  };
}

export async function importPublicKey(b64) {
  const raw = b64decode(b64);
  return crypto.subtle.importKey('spki', raw, { name:'RSA-OAEP', hash:'SHA-256' }, true, ['encrypt']);
}
export async function importPrivateKey(b64) {
  const raw = b64decode(b64);
  return crypto.subtle.importKey('pkcs8', raw, { name:'RSA-OAEP', hash:'SHA-256' }, true, ['decrypt']);
}

/* Export private key (unencrypted) — only stored in browser IndexedDB */
export async function exportPrivateKeyRaw(privateKey) {
  const buf = await crypto.subtle.exportKey('pkcs8', privateKey);
  return b64encode(buf);
}

/* Import private key from base64 */
export async function importPrivateKeyRaw(b64) {
  const raw = b64decode(b64);
  return crypto.subtle.importKey('pkcs8', raw, { name:'RSA-OAEP', hash:'SHA-256' }, true, ['decrypt']);
}

/* ---------- Password-derived KEK (encrypts private key at rest) ---------- */
export async function deriveKEK(password, saltB64, iterations = 150000) {
  const baseKey = await crypto.subtle.importKey(
    'raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']
  );
  const salt = b64decode(saltB64);
  return crypto.subtle.deriveKey(
    { name:'PBKDF2', salt, iterations, hash:'SHA-256' },
    baseKey, { name:'AES-GCM', length:256 }, false, ['encrypt','decrypt']
  );
}
export async function encryptPrivateKey(privB64, password) {
  const saltBuf = crypto.getRandomValues(new Uint8Array(16));
  const saltB64 = b64encode(saltBuf);
  const kek = await deriveKEK(password, saltB64);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name:'AES-GCM', iv }, kek, b64decode(privB64)
  );
  return { encrypted_private_key: b64encode(ct), pk_salt: saltB64 };
}
export async function decryptPrivateKey(encB64, saltB64, password) {
  const kek = await deriveKEK(password, saltB64);
  const raw = b64decode(encB64);
  const iv = raw.slice(0, 12);
  const ct = raw.slice(12);
  const pt = await crypto.subtle.decrypt({ name:'AES-GCM', iv }, kek, ct);
  return b64encode(pt);
}

/* ---------- Chat key (AES-GCM 256) ---------- */
export async function generateChatKey() {
  return crypto.subtle.generateKey({ name:'AES-GCM', length:256 }, true, ['encrypt','decrypt']);
}
export async function exportChatKeyRaw(chatKey) {
  return b64encode(await crypto.subtle.exportKey('raw', chatKey));
}
export async function importChatKeyRaw(rawB64) {
  return crypto.subtle.importKey('raw', b64decode(rawB64), { name:'AES-GCM' }, true, ['encrypt','decrypt']);
}

/* Wrap chatKey with RSA public key */
export async function wrapChatKey(chatKey, recipientPublicKeyB64) {
  const pub = await importPublicKey(recipientPublicKeyB64);
  const raw = await crypto.subtle.exportKey('raw', chatKey);
  const wrapped = await crypto.subtle.encrypt({ name:'RSA-OAEP' }, pub, raw);
  return b64encode(wrapped);
}
export async function unwrapChatKey(wrappedB64, privateKey) {
  const wrapped = b64decode(wrappedB64);
  const raw = await crypto.subtle.decrypt({ name:'RSA-OAEP' }, privateKey, wrapped);
  return crypto.subtle.importKey('raw', raw, { name:'AES-GCM' }, true, ['encrypt','decrypt']);
}

/* ---------- Invite key: derived from invite code ---------- */
export async function deriveInviteKey(code, saltB64, iterations = 150000) {
  const baseKey = await crypto.subtle.importKey(
    'raw', enc.encode(code), 'PBKDF2', false, ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name:'PBKDF2', salt: b64decode(saltB64), iterations, hash:'SHA-256' },
    baseKey, { name:'AES-GCM', length:256 }, false, ['encrypt','decrypt']
  );
}

/* Wrap chatKey with inviteKey (used for invite creation) */
export async function wrapChatKeyWithInvite(chatKey, code, saltB64) {
  const invKey = await deriveInviteKey(code, saltB64);
  const raw = await crypto.subtle.exportKey('raw', chatKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name:'AES-GCM', iv }, invKey, raw);
  const combined = new Uint8Array(12 + ct.byteLength);
  combined.set(iv, 0); combined.set(new Uint8Array(ct), 12);
  return b64encode(combined);
}
export async function unwrapChatKeyWithInvite(wrappedB64, code, saltB64) {
  const invKey = await deriveInviteKey(code, saltB64);
  const raw = b64decode(wrappedB64);
  const iv = raw.slice(0, 12);
  const ct = raw.slice(12);
  const pt = await crypto.subtle.decrypt({ name:'AES-GCM', iv }, invKey, ct);
  return crypto.subtle.importKey('raw', pt, { name:'AES-GCM' }, true, ['encrypt','decrypt']);
}

/* ---------- Encrypt/decrypt message payloads ---------- */
export async function encryptText(chatKey, text) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name:'AES-GCM', iv }, chatKey, enc.encode(text));
  return { ciphertext: b64encode(ct), iv: b64encode(iv) };
}
export async function decryptText(chatKey, ciphertextB64, ivB64) {
  const pt = await crypto.subtle.decrypt(
    { name:'AES-GCM', iv: b64decode(ivB64) }, chatKey, b64decode(ciphertextB64)
  );
  return dec.decode(pt);
}

/* Encrypt arbitrary binary */
export async function encryptBytes(chatKey, buf) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name:'AES-GCM', iv }, chatKey, buf);
  return { ciphertext: new Uint8Array(ct), iv: b64encode(iv) };
}
export async function decryptBytes(chatKey, buf, ivB64) {
  const pt = await crypto.subtle.decrypt(
    { name:'AES-GCM', iv: b64decode(ivB64) }, chatKey, buf
  );
  return new Uint8Array(pt);
}

/* Generate invite code (cryptographically random, URL-safe) */
export function generateInviteCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  return b64urlEncode(bytes);
}
export function generateSalt() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return b64encode(bytes);
}
