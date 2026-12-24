// Thin API client. Auth token stored in localStorage.
const TOKEN_KEY = 'veilchat.token';

export function getToken() { return localStorage.getItem(TOKEN_KEY); }
export function setToken(t) {
  if (t) localStorage.setItem(TOKEN_KEY, t);
  else localStorage.removeItem(TOKEN_KEY);
}

async function req(path, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  const token = getToken();
  if (token) headers['Authorization'] = `Bearer ${token}`;
  if (opts.body && !(opts.body instanceof FormData)) {
    headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(opts.body);
  }
  const res = await fetch(path, { ...opts, headers });
  const ct = res.headers.get('content-type') || '';
  const data = ct.includes('application/json') ? await res.json() : await res.text();
  if (!res.ok) throw Object.assign(new Error(data?.error || 'Request failed'), { status: res.status, data });
  return data;
}

export const api = {
  get: (p) => req(p),
  post: (p, body) => req(p, { method:'POST', body }),
  patch: (p, body) => req(p, { method:'PATCH', body }),
  del: (p) => req(p, { method:'DELETE' }),
  upload: (p, formData) => req(p, { method:'POST', body: formData }),
};
