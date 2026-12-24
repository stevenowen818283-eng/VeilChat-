import { api, getToken, setToken } from './api.js';
import { state, loadPrivateKey, clearPrivateKey, getDeviceToken } from './state.js';
import { importPrivateKeyRaw } from './crypto.js';
import * as views from './views.js';
import * as chat from './chat.js';
import * as admin from './admin.js';

const root = document.getElementById('app');
const GUEST_LEFT_KEY = 'veilchat.guestLeft';

function navigate(name, params = {}) {
  history.pushState({ name, params }, '', hashFor(name, params));
  render();
}
function hashFor(name, params) {
  if (name === 'landing') return '/';
  if (name === 'chat' && params.id) return `/chat/${params.id}`;
  if (name === 'guest-chat' && params.code) return `/join/${params.code}`;
  if (name === 'personal-link' && params.username) return `/u/${params.username}`;
  if (name === 'admin') return '/admin';
  return `/${name}`;
}
function getStoredGuest() {
  try {
    const raw = localStorage.getItem('veilchat.guest');
    if (!raw) return null;
    const g = JSON.parse(raw);
    if (!g?.token || !g?.chatId || !g?.privateKeyB64) return null;
    return g;
  } catch { return null; }
}
function getGuestLeft() {
  try {
    const raw = localStorage.getItem(GUEST_LEFT_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch { return null; }
}
export function setGuestLeft(obj) {
  if (!obj) localStorage.removeItem(GUEST_LEFT_KEY);
  else localStorage.setItem(GUEST_LEFT_KEY, JSON.stringify(obj));
}
function parseRoute() {
  const p = location.pathname;
  if (p === '/') return { name: 'landing' };
  if (p === '/register') return { name: 'register' };
  if (p === '/login') return { name: 'login' };
  if (p === '/forgot') return { name: 'forgot' };
  if (p === '/dashboard') return { name: 'dashboard' };
  if (p === '/new-chat') return { name: 'new-chat' };
  if (p === '/profile') return { name: 'profile' };
  if (p === '/security') return { name: 'security' };
  if (p === '/privacy') return { name: 'privacy' };
  if (p === '/help') return { name: 'help' };
  if (p === '/admin') return { name: 'admin' };
  const mChat = p.match(/^\/chat\/([^/]+)$/);
  if (mChat) return { name: 'chat', params: { id: mChat[1] } };
  const mJoin = p.match(/^\/join\/([^/]+)$/);
  if (mJoin) return { name: 'guest-chat', params: { code: mJoin[1] } };
  const mU = p.match(/^\/u\/([^/]+)$/);
  if (mU) return { name: 'personal-link', params: { username: mU[1] } };
  return { name: 'landing' };
}

export { navigate };

export function toast(msg, type = '') {
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = msg;
  document.getElementById('toast-root').appendChild(el);
  setTimeout(() => el.remove(), 3200);
}

export async function hydrateSession() {
  const g = getStoredGuest();
  if (g && g.token) {
    setToken(g.token);
    state.isGuest = true;
    state.guestToken = g.token;
    state.currentParticipantId = g.participantId;
    state.publicKeyB64 = g.publicKeyB64;
    try { state.privateKey = await importPrivateKeyRaw(g.privateKeyB64); } catch {}
    state.currentChat = { id: g.chatId, name: g.chatName, key_version: g.key_version || 1 };
    return;
  }
  const t = getToken();
  if (!t) return;
  try {
    const { user } = await api.get('/api/auth/me');
    state.user = user;
    state.publicKeyB64 = user.public_key;
    const stored = await loadPrivateKey();
    if (stored?.privKeyB64) state.privateKey = await importPrivateKeyRaw(stored.privKeyB64);
  } catch { setToken(null); }
}

export async function logout() {
  setToken(null);
  state.user = null;
  state.privateKey = null;
  state.publicKeyB64 = null;
  state.isGuest = false;
  localStorage.removeItem('veilchat.guest');
  setGuestLeft(null);
  await clearPrivateKey();
  if (state.socket) { state.socket.disconnect(); state.socket = null; }
  navigate('landing');
}

/* ==================== HELPERS ==================== */
function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

/* ==================== BLANK "LEFT" SCREEN ==================== */
function renderGuestLeftScreen(root, info) {
  const { chatName } = info || {};
  root.innerHTML = `
    <div style="
      min-height:100dvh;min-height:100vh;
      display:flex;align-items:center;justify-content:center;
      padding:24px;background:#0a0c12;
    ">
      <div style="
        background:#11141d;border:1px solid #252b3b;border-radius:14px;
        padding:26px;max-width:420px;width:100%;text-align:center;
        box-shadow:0 10px 30px rgba(0,0,0,.4);
      ">
        <div style="font-size:2.4rem;margin-bottom:8px">👋</div>
        <h2 style="font-size:1.15rem;margin-bottom:8px;color:#e8ecf5">
          ${chatName ? `You left "${escapeHtml(chatName)}"` : 'You left the chat'}
        </h2>
        <p style="color:#9aa3b8;font-size:.9rem;line-height:1.5;margin-bottom:18px">
          Reload this page to enter your name again and start a fresh chat.
        </p>
        <button id="reload-btn" style="
          width:100%;padding:11px 18px;border-radius:9px;border:none;
          background:linear-gradient(135deg,#7c5cff,#5c3dff);color:#fff;
          font-weight:600;cursor:pointer;min-height:44px;font-size:16px;
        ">Reload</button>
      </div>
    </div>
  `;
  root.querySelector('#reload-btn').onclick = () => location.reload();
}

/* ==================== ASK-NAME SCREEN FOR RETURNING GUESTS ==================== */
function renderGuestNameScreen(root, { kind, code, username }) {
  root.innerHTML = `
    <div style="
      min-height:100dvh;min-height:100vh;
      display:flex;align-items:center;justify-content:center;
      padding:24px;background:#0a0c12;
    ">
      <div style="
        background:#11141d;border:1px solid #252b3b;border-radius:14px;
        padding:26px;max-width:420px;width:100%;
        box-shadow:0 10px 30px rgba(0,0,0,.4);
      ">
        <h2 style="font-size:1.15rem;margin-bottom:10px;color:#e8ecf5;text-align:center">
          Enter your name to continue
        </h2>
        <p style="color:#9aa3b8;font-size:.88rem;line-height:1.5;margin-bottom:16px;text-align:center">
          You're joining a private encrypted chat. Your keys are generated locally.
        </p>
        <div style="margin-bottom:12px">
          <label style="display:block;font-size:.85rem;color:#9aa3b8;margin-bottom:6px;font-weight:500">
            Your display name
          </label>
          <input id="dname" placeholder="e.g. Alex" maxlength="60" autocomplete="off" style="
            width:100%;padding:12px 14px;border-radius:9px;border:1px solid #252b3b;
            background:#181c28;color:#e8ecf5;outline:none;font-size:16px;
          ">
        </div>
        <button id="continue-btn" style="
          width:100%;padding:11px 18px;border-radius:9px;border:none;
          background:linear-gradient(135deg,#7c5cff,#5c3dff);color:#fff;
          font-weight:600;cursor:pointer;min-height:44px;font-size:16px;
        ">Continue</button>
      </div>
    </div>
  `;

  const btn = root.querySelector('#continue-btn');
  const input = root.querySelector('#dname');
  input.focus();

  btn.onclick = async () => {
    const name = input.value.trim() || 'Guest';
    btn.disabled = true; btn.textContent = 'Please wait...';
    try {
      setGuestLeft(null);
      if (kind === 'personal') {
        await chat.mountPersonalLink(root, username, name);
      } else if (kind === 'invite') {
        await chat.mountGuestChat(root, code, name);
      } else {
        location.reload();
      }
    } catch (e) {
      toast(e.message || 'Failed', 'error');
      btn.disabled = false; btn.textContent = 'Continue';
    }
  };
}

/* ==================== RENDER ==================== */
export async function render() {
  const route = parseRoute();
  state.route = route;
  root.innerHTML = '';

  const guestLeft = getGuestLeft();
  const storedGuest = getStoredGuest();

  /* ---------- LEFT-GUEST MODE ---------- */
  if (guestLeft && !storedGuest) {
    if (route.name === 'guest-chat') {
      return renderGuestNameScreen(root, { kind: 'invite', code: route.params.code });
    }
    if (route.name === 'personal-link') {
      return renderGuestNameScreen(root, { kind: 'personal', username: route.params.username });
    }
    return renderGuestLeftScreen(root, guestLeft);
  }

  /* ---------- ACTIVE GUEST MODE ---------- */
  if (storedGuest && storedGuest.chatId) {
    if (route.name === 'guest-chat') {
      localStorage.removeItem('veilchat.guest');
      state.isGuest = false;
      return chat.mountGuestChat(root, route.params.code);
    }
    if (route.name === 'personal-link') {
      return chat.mountPersonalLink(root, route.params.username);
    }
    if (route.name === 'chat' && route.params.id === storedGuest.chatId) {
      try {
        if (!state.privateKey) {
          const { importPrivateKeyRaw } = await import('./crypto.js');
          state.privateKey = await importPrivateKeyRaw(storedGuest.privateKeyB64);
        }
        state.guestChat = storedGuest;
        return chat.mountGuestChatResume(root, storedGuest);
      } catch (e) {
        localStorage.removeItem('veilchat.guest');
        setGuestLeft({
          username: storedGuest.ownerUsername || null,
          chatName: storedGuest.chatName || 'Chat',
          code: storedGuest.inviteCode || null,
        });
        return render();
      }
    }
    history.replaceState({}, '', `/chat/${storedGuest.chatId}`);
    state.guestChat = storedGuest;
    return chat.mountGuestChatResume(root, storedGuest);
  }

  /* ---------- NORMAL MODE ---------- */
  if (route.name === 'guest-chat') return chat.mountGuestChat(root, route.params.code);
  if (route.name === 'personal-link') return chat.mountPersonalLink(root, route.params.username);

  root.appendChild(views.renderNav());
  const page = document.createElement('div');
  page.className = 'page-root';
  root.appendChild(page);

  switch (route.name) {
    case 'landing': views.landingPage(page); break;
    case 'register': views.registerPage(page); break;
    case 'login': views.loginPage(page); break;
    case 'forgot': views.forgotPage(page); break;
    case 'dashboard': views.dashboardPage(page); break;
    case 'new-chat': views.newChatPage(page); break;
    case 'profile': views.profilePage(page); break;
    case 'security': views.securityPage(page); break;
    case 'privacy': views.privacyPage(page); break;
    case 'help': views.helpPage(page); break;
    case 'admin': admin.mountAdmin(page); break;
    case 'chat': chat.mountChat(page, route.params.id); break;
    default: views.landingPage(page);
  }
}

window.addEventListener('popstate', render);

(async () => {
  await hydrateSession();
  render();
})();
