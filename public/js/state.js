export const state = {
  user: null,
  privateKey: null,
  publicKeyB64: null,
  chats: [],
  currentChat: null,
  currentChatKey: null,
  currentParticipantId: null,
  isGuest: false,
  guestChat: null,
  guestToken: null,
  socket: null,
  route: { name: 'landing', params: {} },
};

const DB_NAME = 'veilchat-keys';
const STORE = 'keys';
const KEY_ID = 'user-private-key';
const DEVICE_TOKEN_KEY = 'veilchat.device';

function openDB() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(STORE)) req.result.createObjectStore(STORE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export async function savePrivateKey(privKeyB64, publicKeyB64) {
  try {
    const db = await openDB();
    const tx = db.transaction(STORE, 'readwrite');
    tx.objectStore(STORE).put({ privKeyB64, publicKeyB64 }, KEY_ID);
    await new Promise((res, rej) => { tx.oncomplete = res; tx.onerror = () => rej(tx.error); });
  } catch (e) { console.warn('savePrivateKey failed', e); }
}
export async function loadPrivateKey() {
  try {
    const db = await openDB();
    const tx = db.transaction(STORE, 'readonly');
    const req = tx.objectStore(STORE).get(KEY_ID);
    return await new Promise((res, rej) => { req.onsuccess = () => res(req.result || null); req.onerror = () => rej(req.error); });
  } catch { return null; }
}
export async function clearPrivateKey() {
  try {
    const db = await openDB();
    const tx = db.transaction(STORE, 'readwrite');
    tx.objectStore(STORE).delete(KEY_ID);
    await new Promise((res) => { tx.oncomplete = res; });
  } catch {}
}

/* Device token — stable per browser */
export function getDeviceToken() {
  let t = localStorage.getItem(DEVICE_TOKEN_KEY);
  if (!t) {
    t = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
      .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    localStorage.setItem(DEVICE_TOKEN_KEY, t);
  }
  return t;
}
