import { api, getToken, setToken } from './api.js';
import { state } from './state.js';
import { toast, navigate } from './main.js';
import {
  importPrivateKey, unwrapChatKey, wrapChatKey, wrapChatKeyWithInvite,
  unwrapChatKeyWithInvite, encryptText, decryptText, encryptBytes, decryptBytes,
  generateKeypair, generateInviteCode, generateSalt, generateChatKey, importChatKeyRaw,
} from './crypto.js';

let socket = null;
let chatKeyCache = new Map();

function ensureSocket() {
  if (socket) return socket;
  const s = window.io ? window.io({ auth: { token: getToken() } }) : null;
  if (!s) { console.error('Socket.io not loaded'); return null; }
  socket = s;
  state.socket = s;
  return s;
}

/* ==================== REGISTERED USER CHAT ==================== */
export async function mountChat(root, chatId) {
  if (!state.user) return navigate('login');
  if (!state.privateKey) {
    toast('Encryption keys not loaded. Please log in again.', 'error');
    return navigate('login');
  }
  root.innerHTML = `<div class="container"><p class="muted">Loading chat...</p></div>`;
  try {
    const data = await api.get(`/api/chats/${chatId}`);
    const { chat, my_participant, participants } = data;
    let chatKey = chatKeyCache.get(chatId);
    if (!chatKey) {
      chatKey = await unwrapChatKey(my_participant.wrapped_chat_key, state.privateKey);
      chatKeyCache.set(chatId, chatKey);
    }
    state.currentChat = chat;
    state.currentChatKey = chatKey;
    state.currentParticipantId = my_participant.id;

    renderChatRoom(root, {
      chat, participants, my_participant, chatKey, chatId,
      isGuest: false,
    });
  } catch (e) {
    root.innerHTML = `<div class="container"><div class="alert alert-error">${escapeHtml(e.message)}</div></div>`;
  }
}

/* ==================== GUEST JOIN (fresh from invite link) ==================== */
export async function mountGuestChat(root, code) {
  root.innerHTML = `<div class="container-sm"><p class="muted">Validating invite...</p></div>`;
  let info;
  try { info = await api.get(`/api/invites/${code}`); }
  catch (e) {
    root.innerHTML = `<div class="container-sm"><div class="alert alert-error">${escapeHtml(e.message)}</div></div>`;
    return;
  }

  root.innerHTML = `
    <div class="container-sm">
      <div class="card">
        <h2>Join "${escapeHtml(info.chat_name)}"</h2>
        <p class="muted mb">You're joining an end-to-end encrypted chat. Your keys are generated locally — no account required.</p>
        <div class="field"><label>Your display name</label><input id="dname" placeholder="e.g. Alex" maxlength="60"></div>
        <button class="btn btn-primary btn-block" id="join-btn">Join securely</button>
        <p class="small muted center mt">By joining, you agree to keep this conversation private.</p>
      </div>
    </div>
  `;
  root.querySelector('#join-btn').onclick = async () => {
    const name = root.querySelector('#dname').value.trim() || 'Guest';
    const btn = root.querySelector('#join-btn');
    btn.disabled = true; btn.textContent = 'Generating keys...';
    try {
      const kp = await generateKeypair();
      const join = await api.post(`/api/invites/${code}/join`, {
        display_name: name,
        public_key: kp.publicKeyB64,
      });

      // Derive chat key from invite code + salt
      const chatKey = await unwrapChatKeyWithInvite(join.wrapped_key_for_invite, code, join.invite_salt);
      // Upload our own wrapped key
      const wrappedMine = await wrapChatKey(chatKey, kp.publicKeyB64);
      setToken(join.guest_token);
      await api.post(`/api/chats/${join.chat.id}/my-key`, { wrapped_chat_key: wrappedMine });

      // Save everything needed to resume without the invite code
      const guestData = {
        token: join.guest_token,
        chatId: join.chat.id,
        chatName: join.chat.name,
        participantId: join.participant_id,
        privateKeyB64: kp.privateKeyB64,
        publicKeyB64: kp.publicKeyB64,
        displayName: join.display_name,
        // Store the invite-derived material so we can re-derive chatKey after reload
        inviteCode: code,
        inviteSalt: join.invite_salt,
        wrappedKeyForInvite: join.wrapped_key_for_invite,
      };
      localStorage.setItem('veilchat.guest', JSON.stringify(guestData));

      state.isGuest = true;
      state.guestToken = join.guest_token;
      state.privateKey = kp.privateKey;
      state.publicKeyB64 = kp.publicKeyB64;
      state.currentChat = join.chat;
      state.currentChatKey = chatKey;
      state.currentParticipantId = join.participant_id;

      chatKeyCache.set(join.chat.id, chatKey);

      // Change URL but STAY in guest mode (no nav!)
      history.replaceState({}, '', `/chat/${join.chat.id}`);

      const data = await api.get(`/api/chats/${join.chat.id}`);
      renderChatRoom(root, {
        chat: data.chat,
        participants: data.participants,
        my_participant: { id: join.participant_id, role: 'member', wrapped_chat_key: wrappedMine, key_version: data.chat.key_version },
        chatKey,
        chatId: join.chat.id,
        isGuest: true,
      });
    } catch (e) {
      toast(e.message || 'Join failed', 'error');
      btn.disabled = false; btn.textContent = 'Join securely';
    }
  };
}

/* ==================== GUEST RESUME (after reload) ==================== */
export async function mountGuestChatResume(root, g) {
  root.innerHTML = `<div class="container"><p class="muted">Restoring your secure session...</p></div>`;
  try {
    if (!state.privateKey) {
      const { importPrivateKeyRaw } = await import('./crypto.js');
      state.privateKey = await importPrivateKeyRaw(g.privateKeyB64);
    }
    state.publicKeyB64 = g.publicKeyB64;
    state.isGuest = true;
    state.guestToken = g.token;
    state.currentParticipantId = g.participantId;

    // Re-derive chat key
    let chatKey = chatKeyCache.get(g.chatId);
    if (!chatKey) {
      chatKey = await unwrapChatKeyWithInvite(g.wrappedKeyForInvite, g.inviteCode, g.inviteSalt);
      chatKeyCache.set(g.chatId, chatKey);
    }
    state.currentChatKey = chatKey;

    const data = await api.get(`/api/chats/${g.chatId}`);
    state.currentChat = data.chat;

    renderChatRoom(root, {
      chat: data.chat,
      participants: data.participants,
      my_participant: { id: g.participantId, role: 'member', wrapped_chat_key: '', key_version: data.chat.key_version },
      chatKey,
      chatId: g.chatId,
      isGuest: true,
    });
  } catch (e) {
    console.warn('Guest resume failed, clearing', e);
    localStorage.removeItem('veilchat.guest');
    setToken(null);
    state.isGuest = false;
    location.href = '/';
  }
}

/* ==================== RENDER ROOM ==================== */
function renderChatRoom(root, ctx) {
  const { chat, participants, my_participant, chatKey, chatId, isGuest } = ctx;
  const isOwner = my_participant.role === 'owner';

  // Full-screen chat only — no navbar. Add inline styles to lock to viewport.
  root.innerHTML = `
    <div class="chat-room" style="height:100vh;max-height:100vh;display:flex;flex-direction:column">
      <div class="chat-head">
        <div>
          <div class="title">${escapeHtml(chat.name)} ${chat.closed ? '<span class="pill">Closed</span>' : ''}</div>
          <div class="sub">${participants.length} participant${participants.length === 1 ? '' : 's'}</div>
        </div>
        <div class="row">
          ${!isGuest && isOwner ? '<button class="btn btn-sm" id="invite-btn">🔗 Invite</button>' : ''}
          ${!isGuest && isOwner ? '<button class="btn btn-sm" id="settings-btn">⚙️</button>' : ''}
          ${isGuest ? '<button class="btn btn-sm" id="leave-btn">Leave</button>' : '<button class="btn btn-sm" id="back-btn">← Back</button>'}
        </div>
      </div>
      <div class="typing-indicator" id="typing"></div>
      <div class="chat-body" id="chat-body"></div>
      <div class="chat-input">
        <button class="icon-btn" id="attach-btn" title="Attach media">📎</button>
        <textarea id="msg-input" rows="1" placeholder="Type an encrypted message..."></textarea>
        <button class="icon-btn" id="send-btn" title="Send">➤</button>
      </div>
    </div>
    <div id="invite-modal" class="hidden"></div>
  `;

  const leaveBtn = root.querySelector('#leave-btn');
  if (leaveBtn) leaveBtn.onclick = () => {
    if (confirm('Leave this conversation? You will need a new invite to return.')) {
      localStorage.removeItem('veilchat.guest');
      setToken(null);
      state.isGuest = false;
      location.href = '/';
    }
  };
  const backBtn = root.querySelector('#back-btn');
  if (backBtn) backBtn.onclick = () => navigate('dashboard');

  const body = root.querySelector('#chat-body');
  const input = root.querySelector('#msg-input');
  const sendBtn = root.querySelector('#send-btn');
  const attachBtn = root.querySelector('#attach-btn');
  const typing = root.querySelector('#typing');

  loadMessages(chatId, chatKey, body, participants);

  const sock = ensureSocket();
  if (sock) {
    sock.emit('chat:join', { chatId });
    sock.on('message:new', async (m) => {
      if (m.chat_id !== chatId) return;
      await appendMessage(body, m, chatKey, participants, my_participant.id);
      body.scrollTop = body.scrollHeight;
    });
    sock.on('message:deleted', ({ id }) => {
      const el = body.querySelector(`[data-mid="${id}"]`);
      if (el) el.remove();
    });
    sock.on('message:read', ({ participant_id, message_id }) => {
      const el = body.querySelector(`[data-mid="${message_id}"] .read-mark`);
      if (el) el.textContent = '✓✓';
    });
    sock.on('typing', ({ participant_id, display_name, typing: t }) => {
      if (participant_id === my_participant.id) return;
      typing.textContent = t ? `${display_name} is typing...` : '';
    });
  }

  async function sendMessage() {
    const text = input.value.trim();
    if (!text) return;
    input.value = '';
    input.style.height = 'auto';
    const { ciphertext, iv } = await encryptText(chatKey, text);
    try {
      await api.post(`/api/chats/${chatId}/messages`, {
        ciphertext, iv, type: 'text', key_version: chat.key_version,
      });
    } catch (e) { toast(e.message || 'Send failed', 'error'); }
  }
  sendBtn.onclick = sendMessage;
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendMessage(); }
  });
  input.addEventListener('input', () => {
    input.style.height = 'auto';
    input.style.height = Math.min(input.scrollHeight, 120) + 'px';
    if (sock) sock.emit('typing', { chatId, typing: true });
  });
  input.addEventListener('blur', () => {
    if (sock) sock.emit('typing', { chatId, typing: false });
  });

  attachBtn.onclick = () => {
    const fileInput = document.createElement('input');
    fileInput.type = 'file';
    fileInput.accept = 'image/*,video/*,audio/*,.pdf,.doc,.docx,.txt,.zip';
    fileInput.onchange = async () => {
      const file = fileInput.files[0];
      if (!file) return;
      await uploadMedia(file, chatId, chatKey);
    };
    fileInput.click();
  };

  if (!isGuest) {
    const inviteBtn = root.querySelector('#invite-btn');
    if (inviteBtn) inviteBtn.onclick = () => openInviteModal(root, chat, chatKey, chatId, participants);
    const settingsBtn = root.querySelector('#settings-btn');
    if (settingsBtn) settingsBtn.onclick = () => openSettingsModal(root, chat, chatId, participants, my_participant);
  }
}

/* ==================== MESSAGE RENDERING ==================== */
async function loadMessages(chatId, chatKey, body, participants) {
  try {
    const { messages } = await api.get(`/api/chats/${chatId}/messages?limit=100`);
    body.innerHTML = '';
    for (const m of messages) await appendMessage(body, m, chatKey, participants, state.currentParticipantId);
    body.scrollTop = body.scrollHeight;
  } catch (e) { toast(e.message || 'Failed to load messages', 'error'); }
}

async function appendMessage(body, m, chatKey, participants, myId) {
  if (body.querySelector(`[data-mid="${m.id}"]`)) return;
  const isMe = m.sender_id === myId;
  const row = document.createElement('div');
  row.className = `msg-row ${isMe ? 'me' : 'them'}`;
  row.dataset.mid = m.id;

  let content = '';
  let bubbleClass = 'msg-bubble';
  try {
    if (m.type === 'text') {
      const text = await decryptText(chatKey, m.ciphertext, m.iv);
      content = escapeHtml(text);
    } else {
      bubbleClass += ' media';
      content = await renderMedia(chatKey, m);
    }
  } catch (e) {
    content = '<em class="small">🔒 Unable to decrypt (key mismatch)</em>';
  }

  row.innerHTML = `
    <div class="msg-meta">
      ${!isMe ? escapeHtml(m.sender_name) + ' · ' : ''}
      ${new Date(m.created_at).toLocaleTimeString([], { hour:'2-digit', minute:'2-digit' })}
      ${isMe ? '<span class="read-mark"></span>' : ''}
    </div>
    <div class="${bubbleClass}">${content}</div>
    <div class="msg-actions">
      <button data-copy>Copy</button>
      ${isMe ? '<button data-delete>Delete</button>' : ''}
    </div>
  `;
  body.appendChild(row);

  row.querySelector('[data-copy]').onclick = async () => {
    try { await navigator.clipboard.writeText(row.querySelector('.msg-bubble').innerText); toast('Copied', 'success'); } catch {}
  };
  const delBtn = row.querySelector('[data-delete]');
  if (delBtn) delBtn.onclick = async () => {
    if (!confirm('Delete this message?')) return;
    try { await api.del(`/api/chats/${m.chat_id}/messages/${m.id}`); row.remove(); } catch (e) { toast(e.message, 'error'); }
  };
}

async function renderMedia(chatKey, m) {
  let filename = 'file', mime = 'application/octet-stream';
  try {
    const meta = JSON.parse(await decryptText(chatKey, m.ciphertext, m.iv));
    filename = meta.name; mime = meta.mime;
  } catch {}
  const mediaId = m.media_id;
  if (!mediaId) return '<em class="small">[media missing]</em>';

  let blobUrl = null;
  try {
    const token = getToken();
    const res = await fetch(`/api/media/${mediaId}`, { headers: { Authorization: `Bearer ${token}` } });
    if (!res.ok) throw new Error('Download failed');
    const encBuf = new Uint8Array(await res.arrayBuffer());
    const ivB64 = res.headers.get('X-Media-IV') || '';
    const decBuf = await decryptBytes(chatKey, encBuf, ivB64);
    const blob = new Blob([decBuf], { type: mime });
    blobUrl = URL.createObjectURL(blob);
  } catch (e) { return '<em class="small">🔒 Unable to decrypt media</em>'; }

  if (mime.startsWith('image/')) return `<img src="${blobUrl}" alt="${escapeHtml(filename)}">`;
  if (mime.startsWith('video/')) return `<video src="${blobUrl}" controls></video>`;
  if (mime.startsWith('audio/')) return `<audio src="${blobUrl}" controls style="width:100%"></audio>`;
  return `<a class="file-link" href="${blobUrl}" download="${escapeHtml(filename)}">📄 ${escapeHtml(filename)}</a>`;
}

async function uploadMedia(file, chatId, chatKey) {
  toast(`Uploading ${file.name}...`, '');
  try {
    const buf = await file.arrayBuffer();
    const { ciphertext, iv } = await encryptBytes(chatKey, buf);
    const form = new FormData();
    form.append('chatId', chatId);
    form.append('filename', file.name);
    form.append('mime', file.type || 'application/octet-stream');
    form.append('iv', iv);
    form.append('blob', new Blob([ciphertext]), 'encrypted.bin');
    const { media_id } = await api.upload('/api/media/upload', form);

    const meta = await encryptText(chatKey, JSON.stringify({ name: file.name, mime: file.type }));
    await api.post(`/api/chats/${chatId}/messages`, {
      ciphertext: meta.ciphertext, iv: meta.iv, type: 'media', media_id,
    });
  } catch (e) {
    toast(e.message || 'Upload failed', 'error');
  }
}

/* ==================== INVITE MODAL ==================== */
function openInviteModal(root, chat, chatKey, chatId, participants) {
  const modal = root.querySelector('#invite-modal');
  modal.classList.remove('hidden');
  modal.innerHTML = `
    <div style="position:fixed;inset:0;background:rgba(0,0,0,.6);display:grid;place-items:center;z-index:100" id="invite-bg">
      <div class="card" style="max-width:500px;width:90%">
        <div class="row between mb">
          <h2>Invite to "${escapeHtml(chat.name)}"</h2>
          <button class="btn btn-sm" id="close">✕</button>
        </div>
        <div class="field"><label>Expires (days from now, optional)</label><input id="exp" type="number" min="1" placeholder="e.g. 7"></div>
        <div class="field"><label>Max uses (optional)</label><input id="maxu" type="number" min="1"></div>
        <div class="field"><label><input type="checkbox" id="ot" style="width:auto;margin-right:6px"> One-time link</label></div>
        <button class="btn btn-primary btn-block" id="gen">Generate invite link</button>
        <div class="divider"></div>
        <h3 class="small" style="margin-bottom:8px">Active invites</h3>
        <div id="inv-list"><p class="muted small">Loading...</p></div>
      </div>
    </div>
  `;
  modal.querySelector('#close').onclick = () => modal.classList.add('hidden');
  modal.querySelector('#invite-bg').onclick = (e) => { if (e.target.id === 'invite-bg') modal.classList.add('hidden'); };

  async function refreshList() {
    const { invites } = await api.get(`/api/invites/chats/${chatId}/invites`);
    const list = modal.querySelector('#inv-list');
    if (!invites.length) { list.innerHTML = '<p class="muted small">No active invites</p>'; return; }
    list.innerHTML = invites.map(i => `
      <div class="invite-row">
        <code>${location.origin}/join/${i.code}</code>
        <button class="btn btn-sm" data-copy="${i.code}">Copy</button>
        <button class="btn btn-sm btn-danger" data-rev="${i.id}">Revoke</button>
      </div>
    `).join('');
    list.querySelectorAll('[data-copy]').forEach(b => {
      b.onclick = () => {
        navigator.clipboard.writeText(`${location.origin}/join/${b.dataset.copy}`);
        toast('Invite link copied', 'success');
      };
    });
    list.querySelectorAll('[data-rev]').forEach(b => {
      b.onclick = async () => {
        await api.del(`/api/invites/chats/${chatId}/invites/${b.dataset.rev}`);
        toast('Invite revoked', 'success');
        refreshList();
      };
    });
  }
  refreshList();

  modal.querySelector('#gen').onclick = async () => {
    const code = generateInviteCode();
    const salt = generateSalt();
    const wrapped = await wrapChatKeyWithInvite(chatKey, code, salt);
    const expDays = Number(modal.querySelector('#exp').value);
    const maxUses = Number(modal.querySelector('#maxu').value);
    const oneTime = modal.querySelector('#ot').checked;
    try {
      await api.post(`/api/invites/chats/${chatId}/invites`, {
        code, invite_salt: salt, wrapped_key_for_invite: wrapped,
        expires_at: expDays > 0 ? new Date(Date.now() + expDays * 86400000).toISOString() : null,
        max_uses: maxUses > 0 ? maxUses : null,
        one_time: oneTime,
      });
      toast('Invite generated', 'success');
      refreshList();
    } catch (e) { toast(e.message || 'Failed', 'error'); }
  };
}

/* ==================== SETTINGS MODAL ==================== */
function openSettingsModal(root, chat, chatId, participants, myParticipant) {
  const modal = root.querySelector('#invite-modal');
  modal.classList.remove('hidden');
  modal.innerHTML = `
    <div style="position:fixed;inset:0;background:rgba(0,0,0,.6);display:grid;place-items:center;z-index:100" id="set-bg">
      <div class="card" style="max-width:600px;width:90%;max-height:90vh;overflow:auto">
        <div class="row between mb">
          <h2>Chat settings</h2>
          <button class="btn btn-sm" id="close">✕</button>
        </div>
        <div class="field"><label>Rename chat</label>
          <div class="row">
            <input id="new-name" value="${escapeHtml(chat.name)}" style="flex:1">
            <button class="btn btn-sm" id="rename">Save</button>
          </div>
        </div>
        <div class="divider"></div>
        <h3 class="small mb">Security options</h3>
        <div class="field"><label><input type="checkbox" id="guest-access" ${chat.guest_access ? 'checked' : ''} style="width:auto;margin-right:6px"> Allow new guests via invites</label></div>
        <div class="field"><label><input type="checkbox" id="read-receipts" ${chat.read_receipts ? 'checked' : ''} style="width:auto;margin-right:6px"> Read receipts</label></div>
        <div class="field"><label>Disappearing messages (seconds, 0 = off)</label>
          <input id="disappearing" type="number" value="${chat.disappearing_seconds}" min="0"></div>
        <div class="field"><label>Max participants</label>
          <input id="maxp" type="number" value="${chat.max_participants}" min="2" max="200"></div>
        <button class="btn btn-primary btn-block" id="save-settings">Save settings</button>
        <div class="divider"></div>
        <h3 class="small mb">Participants</h3>
        <div id="part-list"></div>
        <div class="divider"></div>
        <div class="row">
          <button class="btn ${chat.closed ? '' : 'btn-danger'}" id="toggle-closed">${chat.closed ? 'Reopen chat' : 'Close chat'}</button>
          <button class="btn btn-danger" id="delete-chat">Delete chat</button>
        </div>
      </div>
    </div>
  `;
  modal.querySelector('#close').onclick = () => modal.classList.add('hidden');
  modal.querySelector('#set-bg').onclick = (e) => { if (e.target.id === 'set-bg') modal.classList.add('hidden'); };

  modal.querySelector('#rename').onclick = async () => {
    const name = modal.querySelector('#new-name').value.trim();
    if (!name) return;
    await api.patch(`/api/chats/${chatId}`, { name });
    toast('Renamed', 'success');
  };
  modal.querySelector('#save-settings').onclick = async () => {
    try {
      await api.patch(`/api/chats/${chatId}`, {
        guest_access: modal.querySelector('#guest-access').checked,
        read_receipts: modal.querySelector('#read-receipts').checked,
        disappearing_seconds: Number(modal.querySelector('#disappearing').value) || 0,
        max_participants: Number(modal.querySelector('#maxp').value) || 50,
      });
      toast('Settings saved', 'success');
    } catch (e) { toast(e.message, 'error'); }
  };
  modal.querySelector('#toggle-closed').onclick = async () => {
    await api.patch(`/api/chats/${chatId}`, { closed: !chat.closed });
    toast(chat.closed ? 'Reopened' : 'Closed', 'success');
    modal.classList.add('hidden');
    location.reload();
  };
  modal.querySelector('#delete-chat').onclick = async () => {
    if (!confirm('Permanently delete this chat and all its messages?')) return;
    await api.del(`/api/chats/${chatId}`);
    toast('Chat deleted', 'success');
    navigate('dashboard');
  };

  const partList = modal.querySelector('#part-list');
  partList.innerHTML = participants.map(p => `
    <div class="row between" style="padding:6px 0;border-bottom:1px solid var(--border)">
      <div>
        <span class="small">${escapeHtml(p.display_name)}</span>
        ${p.role === 'owner' ? '<span class="pill">Owner</span>' : ''}
        ${p.blocked ? '<span class="pill">Blocked</span>' : ''}
      </div>
      ${p.role !== 'owner' ? `
        <div class="row">
          <button class="btn btn-sm" data-block="${p.id}" data-b="${p.blocked}">${p.blocked ? 'Unblock' : 'Block'}</button>
          <button class="btn btn-sm btn-danger" data-remove="${p.id}">Remove</button>
        </div>
      ` : ''}
    </div>
  `).join('');
  partList.querySelectorAll('[data-block]').forEach(b => {
    b.onclick = async () => {
      await api.patch(`/api/chats/${chatId}/participants/${b.dataset.block}`, { blocked: b.dataset.b !== 'true' });
      toast('Updated', 'success');
      modal.classList.add('hidden');
    };
  });
  partList.querySelectorAll('[data-remove]').forEach(b => {
    b.onclick = async () => {
      if (!confirm('Remove this participant?')) return;
      await api.patch(`/api/chats/${chatId}/participants/${b.dataset.remove}`, { removed: true });
      toast('Removed', 'success');
      modal.classList.add('hidden');
    };
  });
}

function escapeHtml(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
