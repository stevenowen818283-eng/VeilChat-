import { api, setToken } from './api.js';
import { state, savePrivateKey } from './state.js';
import { toast, navigate, logout, render } from './main.js';
import {
  generateKeypair, encryptPrivateKey, decryptPrivateKey, importPrivateKey,
  wrapChatKey, generateChatKey,
} from './crypto.js';

export function renderNav() {
  const nav = document.createElement('nav');
  nav.className = 'nav';
  const logged = !!state.user;
  nav.innerHTML = `
    <div class="nav-brand" id="brand">
      <div class="logo">V</div>
      <span>VeilChat</span>
    </div>
    <div class="nav-links">
      ${logged ? `
        <a href="/dashboard" data-nav>Chats</a>
        <a href="/profile" data-nav>Profile</a>
        <a href="/security" data-nav>Security</a>
        <a href="/privacy" data-nav>Privacy</a>
        ${state.user.is_admin ? '<a href="/admin" data-nav>Admin</a>' : ''}
        <a href="/help" data-nav>Help</a>
        <button class="btn btn-sm" id="logout-btn">Log out</button>
      ` : `
        <a href="/help" data-nav>Help</a>
        <a href="/login" data-nav>Log in</a>
        <a href="/register" class="btn btn-primary btn-sm" data-nav>Sign up</a>
      `}
    </div>
  `;
  nav.querySelector('#brand').onclick = () => navigate('landing');
  nav.querySelectorAll('[data-nav]').forEach(a => {
    a.onclick = (e) => { e.preventDefault(); navigate(a.getAttribute('href').replace('/', '')); };
  });
  const lo = nav.querySelector('#logout-btn');
  if (lo) lo.onclick = logout;
  return nav;
}

export function landingPage(root) {
  root.innerHTML = `
    <section class="hero">
      <h1>Private conversations,<br><span>truly encrypted.</span></h1>
      <p>VeilChat encrypts every message, image and video in your browser.
         Create unlimited private rooms and invite anyone with a single link — no account needed.</p>
      <div class="cta">
        <a class="btn btn-primary" href="/register" data-nav>Create account</a>
        <a class="btn" href="/login" data-nav>Log in</a>
      </div>
    </section>
  `;
  root.querySelectorAll('[data-nav]').forEach(a => {
    a.onclick = (e) => { e.preventDefault(); navigate(a.getAttribute('href').replace('/', '')); };
  });
}

export function registerPage(root) {
  root.innerHTML = `
    <div class="container-sm">
      <div class="card">
        <h2>Create your VeilChat account</h2>
        <div id="reg-step-1">
          <div class="field"><label>Full name</label><input id="full_name" autocomplete="name"></div>
          <div class="field"><label>Email</label><input id="email" type="email" autocomplete="email"></div>
          <div class="field"><label>Username</label><input id="username" autocomplete="username" placeholder="letters, numbers, . or _"></div>
          <div class="field"><label>Password</label><input id="password" type="password" autocomplete="new-password"></div>
          <div class="field"><label>Confirm password</label><input id="password2" type="password" autocomplete="new-password"></div>
          <div class="alert alert-info small">Your RSA encryption keys are generated in your browser. Your password protects your private key — we never see it.</div>
          <button class="btn btn-primary btn-block" id="reg-btn">Create account</button>
          <p class="center small mt">Already have an account? <a href="/login" data-nav>Log in</a></p>
        </div>
        <div id="reg-step-2" class="hidden">
          <h2>Set up your authenticator</h2>
          <p class="muted mb">Scan this QR code with Google Authenticator, Authy, or any TOTP app.</p>
          <div class="center mb"><img id="qr" style="background:#fff;padding:12px;border-radius:12px;max-width:220px"></div>
          <p class="small muted mb">Or enter this secret manually:</p>
          <code id="secret" class="pill" style="display:block;margin-bottom:12px;word-break:break-all"></code>
          <div class="field"><label>Enter the 6-digit code</label><input id="totp" inputmode="numeric" maxlength="6"></div>
          <button class="btn btn-primary btn-block" id="confirm-btn">Confirm and finish</button>
        </div>
      </div>
    </div>
  `;
  root.querySelectorAll('[data-nav]').forEach(a => {
    a.onclick = (e) => { e.preventDefault(); navigate(a.getAttribute('href').replace('/', '')); };
  });

  let verifyToken = null;
  let pendingPrivateKeyB64 = null;

  root.querySelector('#reg-btn').onclick = async () => {
    const full_name = root.querySelector('#full_name').value.trim();
    const email = root.querySelector('#email').value.trim();
    const username = root.querySelector('#username').value.trim();
    const password = root.querySelector('#password').value;
    const password2 = root.querySelector('#password2').value;
    if (!full_name || !email || !username || !password) return toast('Fill all fields', 'error');
    if (password !== password2) return toast('Passwords do not match', 'error');
    if (password.length < 8) return toast('Password must be at least 8 characters', 'error');

    const btn = root.querySelector('#reg-btn');
    btn.disabled = true; btn.textContent = 'Generating keys...';
    try {
      const kp = await generateKeypair();
      pendingPrivateKeyB64 = kp.privateKeyB64;
      const { encrypted_private_key, pk_salt } = await encryptPrivateKey(kp.privateKeyB64, password);
      const res = await api.post('/api/auth/register', {
        full_name, email, username, password,
        public_key: kp.publicKeyB64, encrypted_private_key, pk_salt,
      });
      verifyToken = res.verify_token;
      root.querySelector('#qr').src = res.qr_data_url;
      root.querySelector('#secret').textContent = res.totp_secret;
      root.querySelector('#reg-step-1').classList.add('hidden');
      root.querySelector('#reg-step-2').classList.remove('hidden');
    } catch (e) {
      toast(e.message || 'Registration failed', 'error');
      btn.disabled = false; btn.textContent = 'Create account';
    }
  };

  root.querySelector('#confirm-btn').onclick = async () => {
    const code = root.querySelector('#totp').value.trim();
    if (!code) return toast('Enter the code', 'error');
    try {
      const res = await api.post('/api/auth/register/confirm', { verify_token: verifyToken, code });
      setToken(res.token);
      state.user = res.user;
      state.publicKeyB64 = res.user.public_key;
      state.privateKey = await importPrivateKey(pendingPrivateKeyB64);
      await savePrivateKey(pendingPrivateKeyB64, res.user.public_key);
      toast('Welcome to VeilChat!', 'success');
      navigate('dashboard');
    } catch (e) { toast(e.message || 'Confirmation failed', 'error'); }
  };
}

export function loginPage(root) {
  root.innerHTML = `
    <div class="container-sm">
      <div class="card">
        <h2>Log in</h2>
        <div id="login-step-1">
          <div class="field"><label>Email or username</label><input id="identifier" autocomplete="username"></div>
          <div class="field"><label>Password</label><input id="password" type="password" autocomplete="current-password"></div>
          <button class="btn btn-primary btn-block" id="login-btn">Continue</button>
          <p class="center small mt"><a href="/forgot" data-nav>Forgot password?</a></p>
          <p class="center small">No account? <a href="/register" data-nav>Sign up</a></p>
        </div>
        <div id="login-step-2" class="hidden">
          <p class="muted mb">Enter the 6-digit code from your authenticator app.</p>
          <div class="field"><label>Authenticator code</label><input id="totp" inputmode="numeric" maxlength="6"></div>
          <button class="btn btn-primary btn-block" id="verify-btn">Log in</button>
        </div>
      </div>
    </div>
  `;
  root.querySelectorAll('[data-nav]').forEach(a => {
    a.onclick = (e) => { e.preventDefault(); navigate(a.getAttribute('href').replace('/', '')); };
  });

  let pendingToken = null;
  let passwordCache = null;

  root.querySelector('#login-btn').onclick = async () => {
    const identifier = root.querySelector('#identifier').value.trim();
    const password = root.querySelector('#password').value;
    if (!identifier || !password) return toast('Fill all fields', 'error');
    try {
      const res = await api.post('/api/auth/login', { identifier, password });
      if (res.token) {
        // Admin direct login
        setToken(res.token);
        state.user = res.user;
        state.publicKeyB64 = res.user.public_key;
        if (res.encrypted_private_key && res.pk_salt) {
          try {
            const privB64 = await decryptPrivateKey(res.encrypted_private_key, res.pk_salt, password);
            state.privateKey = await importPrivateKey(privB64);
            await savePrivateKey(privB64, res.user.public_key);
          } catch {}
        }
        toast('Welcome, Admin!', 'success');
        navigate('admin');
        return;
      }
      pendingToken = res.pending_token;
      passwordCache = password;
      root.querySelector('#login-step-1').classList.add('hidden');
      root.querySelector('#login-step-2').classList.remove('hidden');
    } catch (e) { toast(e.message || 'Login failed', 'error'); }
  };

  root.querySelector('#verify-btn').onclick = async () => {
    const code = root.querySelector('#totp').value.trim();
    if (!code) return toast('Enter the code', 'error');
    try {
      const res = await api.post('/api/auth/login/verify', { pending_token: pendingToken, code });
      setToken(res.token);
      state.user = res.user;
      state.publicKeyB64 = res.user.public_key;
      const privB64 = await decryptPrivateKey(res.encrypted_private_key, res.pk_salt, passwordCache);
      state.privateKey = await importPrivateKey(privB64);
      await savePrivateKey(privB64, res.user.public_key);
      toast('Welcome back!', 'success');
      navigate('dashboard');
    } catch (e) { toast(e.message || 'Verification failed', 'error'); }
  };
}

export function forgotPage(root) {
  root.innerHTML = `
    <div class="container-sm">
      <div class="card">
        <h2>Reset your password</h2>
        <p class="muted mb">Recovery is verified with your authenticator app.</p>
        <div id="fp-1">
          <div class="field"><label>Email or username</label><input id="identifier"></div>
          <button class="btn btn-primary btn-block" id="fp-btn">Continue</button>
        </div>
        <div id="fp-2" class="hidden">
          <div class="field"><label>New password</label><input id="np" type="password"></div>
          <div class="field"><label>Confirm new password</label><input id="np2" type="password"></div>
          <div class="field"><label>Authenticator code</label><input id="code" inputmode="numeric" maxlength="6"></div>
          <button class="btn btn-primary btn-block" id="fp-complete">Reset password</button>
        </div>
      </div>
    </div>
  `;
  let pendingToken = null;
  root.querySelector('#fp-btn').onclick = async () => {
    const identifier = root.querySelector('#identifier').value.trim();
    try {
      const res = await api.post('/api/auth/forgot/init', { identifier });
      pendingToken = res.pending_token;
      root.querySelector('#fp-1').classList.add('hidden');
      root.querySelector('#fp-2').classList.remove('hidden');
    } catch (e) { toast(e.message || 'Not found', 'error'); }
  };
  root.querySelector('#fp-complete').onclick = async () => {
    const np = root.querySelector('#np').value;
    const np2 = root.querySelector('#np2').value;
    const code = root.querySelector('#code').value.trim();
    if (np.length < 8) return toast('Password too short', 'error');
    if (np !== np2) return toast('Passwords do not match', 'error');
    try {
      const kp = await generateKeypair();
      const { encrypted_private_key, pk_salt } = await encryptPrivateKey(kp.privateKeyB64, np);
      await api.post('/api/auth/forgot/complete', {
        pending_token: pendingToken, code, new_password: np,
        public_key: kp.publicKeyB64, encrypted_private_key, pk_salt,
      });
      toast('Password reset. Please log in.', 'success');
      navigate('login');
    } catch (e) { toast(e.message || 'Reset failed', 'error'); }
  };
}

export async function dashboardPage(root) {
  if (!state.user) return navigate('login');
  root.innerHTML = `
    <div class="container">
      <div class="dash-head">
        <div>
          <h2>Your conversations</h2>
          <p class="muted small">All chats created and joined by you.</p>
        </div>
        <a class="btn btn-primary" href="/new-chat" data-nav>+ New chat</a>
      </div>
      <div id="chats-grid" class="chat-grid"><p class="muted">Loading...</p></div>
    </div>
  `;
  root.querySelectorAll('[data-nav]').forEach(a => {
    a.onclick = (e) => { e.preventDefault(); navigate(a.getAttribute('href').replace('/', '')); };
  });
  try {
    const { chats } = await api.get('/api/chats');
    state.chats = chats;
    const grid = root.querySelector('#chats-grid');
    if (!chats.length) {
      grid.innerHTML = `<p class="muted">No conversations yet. Click "New chat" to create your first encrypted room.</p>`;
      return;
    }
    grid.innerHTML = chats.map(c => `
      <div class="chat-card" data-id="${c.id}">
        <div class="row between">
          <span class="name">${escapeHtml(c.name)}</span>
          ${c.closed ? '<span class="badge closed">Closed</span>' : '<span class="badge">Active</span>'}
        </div>
        <div class="meta">
          <span>${c.participant_count} participant${c.participant_count === 1 ? '' : 's'}</span>
          <span>${c.message_count} message${c.message_count === 1 ? '' : 's'}</span>
        </div>
        <div class="meta">
          <span>${c.my_role === 'owner' ? '👑 Owner' : '👤 Member'}</span>
          <span>${new Date(c.created_at).toLocaleDateString()}</span>
        </div>
      </div>
    `).join('');
    grid.querySelectorAll('.chat-card').forEach(el => {
      el.onclick = () => navigate('chat', { id: el.dataset.id });
    });
  } catch (e) { toast(e.message || 'Failed to load chats', 'error'); }
}

export function newChatPage(root) {
  if (!state.user) return navigate('login');
  if (!state.privateKey || !state.publicKeyB64) {
    toast('Encryption keys not loaded. Please log in again.', 'error');
    return navigate('login');
  }
  root.innerHTML = `
    <div class="container-sm">
      <div class="card">
        <h2>Create a new private chat</h2>
        <p class="muted mb">A unique encryption key will be generated in your browser.</p>
        <div class="field"><label>Conversation name</label><input id="name" placeholder="e.g. Family, Business, Personal..." maxlength="80"></div>
        <div class="field"><label>Max participants (optional)</label><input id="maxp" type="number" value="50" min="2" max="200"></div>
        <div class="field"><label><input type="checkbox" id="temp" style="width:auto;margin-right:6px"> Temporary chat (closes after 24h)</label></div>
        <button class="btn btn-primary btn-block" id="create-btn">Create encrypted chat</button>
      </div>
    </div>
  `;
  root.querySelector('#create-btn').onclick = async () => {
    const name = root.querySelector('#name').value.trim();
    if (!name) return toast('Enter a name', 'error');
    const btn = root.querySelector('#create-btn');
    btn.disabled = true; btn.textContent = 'Creating...';
    try {
      const chatKey = await generateChatKey();
      const wrapped = await wrapChatKey(chatKey, state.publicKeyB64);
      const { chat } = await api.post('/api/chats', {
        name,
        wrapped_chat_key: wrapped,
        max_participants: Number(root.querySelector('#maxp').value) || 50,
        temporary: root.querySelector('#temp').checked,
      });
      toast('Chat created', 'success');
      navigate('chat', { id: chat.id });
    } catch (e) {
      toast(e.message || 'Failed', 'error');
      btn.disabled = false; btn.textContent = 'Create encrypted chat';
    }
  };
}

export async function profilePage(root) {
  if (!state.user) return navigate('login');
  root.innerHTML = `
    <div class="container-sm">
      <div class="card">
        <h2>Profile settings</h2>
        <div class="field"><label>Full name</label><input id="full_name" value="${escapeAttr(state.user.full_name)}"></div>
        <div class="field"><label>Username</label><input id="username" value="${escapeAttr(state.user.username)}"></div>
        <div class="field"><label>Email</label><input value="${escapeAttr(state.user.email)}" disabled></div>
        <button class="btn btn-primary" id="save">Save changes</button>
      </div>
    </div>
  `;
  root.querySelector('#save').onclick = async () => {
    try {
      const { user } = await api.patch('/api/auth/me', {
        full_name: root.querySelector('#full_name').value.trim(),
        username: root.querySelector('#username').value.trim(),
      });
      state.user = user;
      toast('Profile updated', 'success');
      render();
    } catch (e) { toast(e.message || 'Update failed', 'error'); }
  };
}

export async function securityPage(root) {
  if (!state.user) return navigate('login');
  root.innerHTML = `
    <div class="container">
      <div class="card"><h2>Account security</h2></div>
    </div>
  `;
}

export async function privacyPage(root) {
  if (!state.user) return navigate('login');
  root.innerHTML = `<div class="container-sm"><div class="card"><h2>Privacy settings</h2></div></div>`;
}

export function helpPage(root) {
  root.innerHTML = `<div class="container"><div class="card"><h2>Help & Support</h2></div></div>`;
}

function escapeHtml(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function escapeAttr(s) { return escapeHtml(s); }
export { escapeHtml };
