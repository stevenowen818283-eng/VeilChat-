import { api } from './api.js';
import { state } from './state.js';
import { toast } from './main.js';

export async function mountAdmin(root) {
  if (!state.user?.is_admin) {
    root.innerHTML = `<div class="container"><div class="alert alert-error">Admin access required</div></div>`;
    return;
  }
  root.innerHTML = `
    <div class="container">
      <h2>Admin Panel</h2>
      <div class="chat-grid mb" id="stats"></div>
      <div class="card">
        <h2>Users</h2>
        <div id="users"><p class="muted">Loading...</p></div>
      </div>
      <div class="card">
        <h2>Reports</h2>
        <div id="reports"><p class="muted">Loading...</p></div>
      </div>
    </div>
  `;
  try {
    const stats = await api.get('/api/admin/stats');
    root.querySelector('#stats').innerHTML = `
      <div class="chat-card"><span class="name">Users</span><span class="meta">${stats.users}</span></div>
      <div class="chat-card"><span class="name">Chats</span><span class="meta">${stats.chats}</span></div>
      <div class="chat-card"><span class="name">Messages</span><span class="meta">${stats.messages}</span></div>
      <div class="chat-card"><span class="name">Open reports</span><span class="meta">${stats.open_reports}</span></div>
    `;
  } catch (e) { toast(e.message, 'error'); }

  try {
    const { users } = await api.get('/api/admin/users');
    root.querySelector('#users').innerHTML = users.map(u => `
      <div class="row between" style="padding:8px 0;border-bottom:1px solid var(--border);gap:8px;flex-wrap:wrap">
        <div style="min-width:0;flex:1">
          <div class="small"><strong>${escapeHtml(u.username)}</strong> — ${escapeHtml(u.email)}</div>
          <div class="small muted">${escapeHtml(u.full_name)} · joined ${new Date(u.created_at).toLocaleDateString()}</div>
        </div>
        <div class="row" style="gap:6px;flex-wrap:wrap">
          ${u.is_admin ? '<span class="pill">Admin</span>' : ''}
          ${u.banned ? '<span class="pill">Banned</span>' : ''}
          <button class="btn btn-sm" data-ban="${u.id}" data-b="${u.banned}">${u.banned ? 'Unban' : 'Ban'}</button>
          ${u.is_admin ? '' : `<button class="btn btn-sm btn-danger" data-del="${u.id}" data-u="${escapeHtml(u.username)}">Delete</button>`}
        </div>
      </div>
    `).join('');
    root.querySelectorAll('[data-ban]').forEach(b => {
      b.onclick = async () => {
        await api.patch(`/api/admin/users/${b.dataset.ban}`, { banned: b.dataset.b !== 'true' });
        toast('Updated', 'success');
        mountAdmin(root);
      };
    });
    root.querySelectorAll('[data-del]').forEach(b => {
      b.onclick = async () => {
        if (!confirm(`Permanently delete user "${b.dataset.u}" and all their chats/messages? This cannot be undone.`)) return;
        try {
          await api.del(`/api/admin/users/${b.dataset.del}`);
          toast('User deleted', 'success');
          mountAdmin(root);
        } catch (e) { toast(e.message || 'Delete failed', 'error'); }
      };
    });
  } catch (e) { toast(e.message, 'error'); }

  try {
    const { reports } = await api.get('/api/admin/reports');
    root.querySelector('#reports').innerHTML = reports.length ? reports.map(r => `
      <div class="row between" style="padding:8px 0;border-bottom:1px solid var(--border)">
        <div>
          <div class="small">${escapeHtml(r.reason || 'No reason')}</div>
          <div class="small muted">Chat: ${escapeHtml(r.chat_name || '?')} · ${new Date(r.created_at).toLocaleString()}</div>
        </div>
        ${r.status === 'open' ? `<button class="btn btn-sm" data-res="${r.id}">Resolve</button>` : '<span class="pill">Resolved</span>'}
      </div>
    `).join('') : '<p class="muted">No reports</p>';
    root.querySelectorAll('[data-res]').forEach(b => {
      b.onclick = async () => { await api.post(`/api/admin/reports/${b.dataset.res}/resolve`); toast('Resolved', 'success'); mountAdmin(root); };
    });
  } catch (e) { toast(e.message, 'error'); }
}

function escapeHtml(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
