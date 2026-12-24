import { api, getToken, setToken } from './api.js';
import { state, loadPrivateKey, clearPrivateKey } from './state.js';
import { importPrivateKeyRaw } from './crypto.js';
import * as views from './views.js';
import * as chat from './chat.js';
import * as admin from './admin.js';

const root = document.getElementById('app');

function navigate(name, params = {}) {
  history.pushState({ name, params }, '', hashFor(name, params));
  render();
}
function hashFor(name, params) {
  if (name === 'landing') return '/';
  if (name === 'chat' && params.id) return `/chat/${params.id}`;
  if (name === 'guest-chat' && params.code) return `/join/${params.code}`;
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

  return { name: 'landing' };
}

export { navigate };

export function toast(msg, type = '') {
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = msg;
  document.getElementById('toast-root').appendChild(el);
  setTimeout(() => el.remove(), 3500);
}

export async function hydrateSession() {
  // If a guest session is stored, restore it and do NOT call /api/auth/me.
  const g = getStoredGuest();
  if (g && g.token) {
    setToken(g.token);
    state.isGuest = true;
    state.guestToken = g.token;
    state.currentParticipantId = g.participantId;
    state.publicKeyB64 = g.publicKeyB64;
    try {
      const { importPrivateKeyRaw } = await import('./crypto.js');
      state.privateKey = await importPrivateKeyRaw(g.privateKeyB64);
    } catch {}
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
    if (stored?.privKeyB64) {
      state.privateKey = await importPrivateKeyRaw(stored.privKeyB64);
    }
  } catch (e) {
    setToken(null);
  }
}

export async function logout() {
  setToken(null);
  state.user = null;
  state.privateKey = null;
  state.publicKeyB64 = null;
  state.isGuest = false;
  localStorage.removeItem('veilchat.guest');
  await clearPrivateKey();
  if (state.socket) { state.socket.disconnect(); state.socket = null; }
  navigate('landing');
}

export async function render() {
  const route = parseRoute();
  state.route = route;
  root.innerHTML = '';

  /* ---------- GUEST MODE (chat only — no navbar, no site pages) ---------- */
  const g = getStoredGuest();
  if (g && g.chatId) {
    // If the user is on /join/CODE, clear the old guest and re-join with the new code.
    if (route.name === 'guest-chat') {
      localStorage.removeItem('veilchat.guest');
      state.isGuest = false;
      return chat.mountGuestChat(root, route.params.code);
    }

    // If on /chat/:id matching their guest chat, render the guest chat room.
    if (route.name === 'chat' && route.params.id === g.chatId) {
      // Hydrate keys from storage if needed
      try {
        if (!state.privateKey) {
          const { importPrivateKeyRaw } = await import('./crypto.js');
          state.privateKey = await importPrivateKeyRaw(g.privateKeyB64);
        }
        const { importChatKeyRaw } = await import('./crypto.js');
        const { unwrapChatKeyWithInvite } = await import('./crypto.js');
        // We stored the invite code, salt, wrapped key at join time to re-derive the chat key.
        // If not stored, fall back to asking the server for the wrapped key for this participant.
        // But in chat.js we will have stored chat key raw + salt + code in localStorage for guests.
        state.guestChat = g;
        return chat.mountGuestChatResume(root, g);
      } catch (e) {
        // If keys cannot be restored, clear and send to landing.
        localStorage.removeItem('veilchat.guest');
        return render();
      }
    }

    // Any other route while a guest exists: force them into their chat only.
    history.replaceState({}, '', `/chat/${g.chatId}`);
    state.guestChat = g;
    return chat.mountGuestChatResume(root, g);
  }

  /* ---------- NORMAL MODE ---------- */
  if (route.name === 'guest-chat') {
    return chat.mountGuestChat(root, route.params.code);
  }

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
