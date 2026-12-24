const express = require('express');
const bcrypt = require('bcryptjs');
const speakeasy = require('speakeasy');
const QRCode = require('qrcode');
const { pool } = require('../db');
const { randomToken, hashToken, isEmail, isUsername, sanitize } = require('./util');

const router = express.Router();

function issueSession(userId, req) {
  const token = randomToken(32);
  const expires = new Date(Date.now() + (Number(process.env.SESSION_TTL_DAYS) || 30) * 86400000);
  return pool.query(
    `INSERT INTO sessions (user_id, token_hash, user_agent, ip, expires_at)
     VALUES ($1,$2,$3,$4,$5)`,
    [userId, hashToken(token), req.headers['user-agent'] || '', req.ip || '', expires]
  ).then(() => ({ token, expires }));
}

function issuePending(kind, userId, meta = {}, ttlMin = 10) {
  const token = randomToken(24);
  const expires = new Date(Date.now() + ttlMin * 60000);
  return pool.query(
    `INSERT INTO pending_auth (kind, user_id, token_hash, meta, expires_at)
     VALUES ($1,$2,$3,$4,$5)`,
    [kind, userId, hashToken(token), JSON.stringify(meta), expires]
  ).then(() => token);
}

async function consumePending(token, kinds) {
  const { rows } = await pool.query(
    `DELETE FROM pending_auth
     WHERE token_hash=$1 AND expires_at > NOW() AND kind = ANY($2)
     RETURNING *`,
    [hashToken(token), kinds]
  );
  return rows[0] || null;
}

/* ---------- REGISTER ---------- */
router.post('/register', async (req, res) => {
  try {
    const { full_name, email, username, password, public_key, encrypted_private_key, pk_salt } = req.body;
    if (!isEmail(email)) return res.status(400).json({ error: 'Invalid email' });
    if (!isUsername(username)) return res.status(400).json({ error: 'Invalid username (3-32, letters/numbers/._)' });
    if (!password || password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });
    if (!public_key || !encrypted_private_key || !pk_salt)
      return res.status(400).json({ error: 'Missing encryption material' });

    const existing = await pool.query(
      'SELECT id FROM users WHERE email=$1 OR username=$2', [email, username]
    );
    if (existing.rows.length) return res.status(409).json({ error: 'Email or username already taken' });

    const hash = await bcrypt.hash(password, 12);
    const secret = speakeasy.generateSecret({ name: `VeilChat (${email})`, length: 20 });
    const otpauth = secret.otpauth_url;

    const { rows } = await pool.query(
      `INSERT INTO users
        (full_name, email, username, password_hash, totp_secret, public_key, encrypted_private_key, pk_salt)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
       RETURNING id, email`,
      [sanitize(full_name, 100), email, username, hash, secret.base32,
       public_key, encrypted_private_key, pk_salt]
    );
    const pending = await issuePending('register', rows[0].id, {}, 15);
    const qr = await QRCode.toDataURL(otpauth);
    res.json({
      verify_token: pending,
      totp_secret: secret.base32,
      totp_uri: otpauth,
      qr_data_url: qr,
      email: rows[0].email
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Registration failed' });
  }
});

router.post('/register/confirm', async (req, res) => {
  const { verify_token, code } = req.body;
  const pending = await consumePending(verify_token, ['register']);
  if (!pending) return res.status(400).json({ error: 'Invalid or expired verification' });

  const { rows } = await pool.query('SELECT * FROM users WHERE id=$1', [pending.user_id]);
  const user = rows[0];
  if (!user) return res.status(400).json({ error: 'User not found' });

  const ok = speakeasy.totp.verify({
    secret: user.totp_secret, encoding: 'base32', token: code, window: 1
  });
  if (!ok) return res.status(401).json({ error: 'Invalid authenticator code' });

  await pool.query('UPDATE users SET totp_enabled=TRUE, registered=TRUE WHERE id=$1', [user.id]);
  const { token } = await issueSession(user.id, req);
  await pool.query(
    'INSERT INTO login_events (user_id, ip, user_agent) VALUES ($1,$2,$3)',
    [user.id, req.ip || '', req.headers['user-agent'] || '']
  );
  res.json({ token, user: publicUser(user) });
});

/* ---------- LOGIN (2-step with TOTP) ---------- */
router.post('/login', async (req, res) => {
  const { identifier, password } = req.body;
  const { rows } = await pool.query(
    'SELECT * FROM users WHERE email=$1 OR username=$1', [identifier]
  );
  const user = rows[0];
  if (!user || !user.registered)
    return res.status(401).json({ error: 'Invalid credentials' });
  if (user.banned) return res.status(403).json({ error: 'Account suspended' });

  const ok = await bcrypt.compare(password || '', user.password_hash);
  if (!ok) return res.status(401).json({ error: 'Invalid credentials' });

  /* ---------- ADMIN LOGIN (no TOTP) ---------- */
  if (user.is_admin && !user.totp_enabled) {
    const { token } = await issueSession(user.id, req);
    await pool.query('UPDATE users SET last_login=NOW() WHERE id=$1', [user.id]);
    await pool.query(
      'INSERT INTO login_events (user_id, ip, user_agent) VALUES ($1,$2,$3)',
      [user.id, req.ip || '', req.headers['user-agent'] || '']
    );
    return res.json({
      token,
      user: publicUser(user),
      encrypted_private_key: user.encrypted_private_key,
      pk_salt: user.pk_salt,
      is_admin_login: true,
    });
  }

  const pending = await issuePending('login', user.id, {}, 10);
  res.json({ pending_token: pending, totp_required: true });
});

router.post('/login/verify', async (req, res) => {
  const { pending_token, code } = req.body;
  const pending = await consumePending(pending_token, ['login']);
  if (!pending) return res.status(400).json({ error: 'Invalid or expired verification' });

  const { rows } = await pool.query('SELECT * FROM users WHERE id=$1', [pending.user_id]);
  const user = rows[0];
  if (!user || !user.totp_enabled)
    return res.status(401).json({ error: 'Authenticator not configured' });

  const ok = speakeasy.totp.verify({
    secret: user.totp_secret, encoding: 'base32', token: code, window: 1
  });
  if (!ok) return res.status(401).json({ error: 'Invalid authenticator code' });

  const { token } = await issueSession(user.id, req);
  await pool.query('UPDATE users SET last_login=NOW() WHERE id=$1', [user.id]);
  await pool.query(
    'INSERT INTO login_events (user_id, ip, user_agent) VALUES ($1,$2,$3)',
    [user.id, req.ip || '', req.headers['user-agent'] || '']
  );
  res.json({
    token,
    user: publicUser(user),
    encrypted_private_key: user.encrypted_private_key,
    pk_salt: user.pk_salt,
  });
});

/* ---------- FORGOT PASSWORD (authenticator-verified) ---------- */
router.post('/forgot/init', async (req, res) => {
  const { identifier } = req.body;
  const { rows } = await pool.query(
    'SELECT id, totp_enabled FROM users WHERE email=$1 OR username=$1', [identifier]
  );
  const user = rows[0];
  if (!user || !user.totp_enabled)
    return res.status(404).json({ error: 'No recovery account found with authenticator enabled' });
  const pending = await issuePending('forgot', user.id, {}, 15);
  res.json({ pending_token: pending });
});

router.post('/forgot/complete', async (req, res) => {
  const { pending_token, code, new_password, public_key, encrypted_private_key, pk_salt } = req.body;
  if (!new_password || new_password.length < 8)
    return res.status(400).json({ error: 'Password too short' });
  if (!public_key || !encrypted_private_key || !pk_salt)
    return res.status(400).json({ error: 'Missing new encryption material' });

  const pending = await consumePending(pending_token, ['forgot']);
  if (!pending) return res.status(400).json({ error: 'Invalid or expired token' });

  const { rows } = await pool.query('SELECT * FROM users WHERE id=$1', [pending.user_id]);
  const user = rows[0];
  if (!user) return res.status(400).json({ error: 'User not found' });

  const ok = speakeasy.totp.verify({
    secret: user.totp_secret, encoding: 'base32', token: code, window: 1
  });
  if (!ok) return res.status(401).json({ error: 'Invalid authenticator code' });

  const hash = await bcrypt.hash(new_password, 12);
  await pool.query(
    `UPDATE users SET password_hash=$1, public_key=$2, encrypted_private_key=$3, pk_salt=$4 WHERE id=$5`,
    [hash, public_key, encrypted_private_key, pk_salt, user.id]
  );
  await pool.query('UPDATE sessions SET revoked=TRUE WHERE user_id=$1', [user.id]);
  res.json({ success: true, message: 'Password reset. You may now log in.' });
});

/* ---------- USER PROFILE ---------- */
router.get('/me', async (req, res) => {
  if (!req.user) return res.status(401).json({ error: 'Unauthorized' });
  res.json({
    user: publicUser(req.user),
    encrypted_private_key: req.user.encrypted_private_key,
    pk_salt: req.user.pk_salt,
  });
});

router.patch('/me', async (req, res) => {
  if (!req.user) return res.status(401).json({ error: 'Unauthorized' });
  const { full_name, username } = req.body;
  try {
    if (username && username !== req.user.username && !isUsername(username))
      return res.status(400).json({ error: 'Invalid username' });
    await pool.query(
      'UPDATE users SET full_name=COALESCE($1, full_name), username=COALESCE($2, username) WHERE id=$3',
      [full_name ? sanitize(full_name, 100) : null, username || null, req.user.id]
    );
    const { rows } = await pool.query('SELECT * FROM users WHERE id=$1', [req.user.id]);
    res.json({ user: publicUser(rows[0]) });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Username taken' });
    res.status(500).json({ error: 'Update failed' });
  }
});

router.patch('/me/security', async (req, res) => {
  if (!req.user) return res.status(401).json({ error: 'Unauthorized' });
  const { login_notifications } = req.body;
  await pool.query(
    'UPDATE users SET login_notifications=COALESCE($1, login_notifications) WHERE id=$2',
    [typeof login_notifications === 'boolean' ? login_notifications : null, req.user.id]
  );
  res.json({ success: true });
});

router.get('/me/sessions', async (req, res) => {
  if (!req.user) return res.status(401).json({ error: 'Unauthorized' });
  const { rows } = await pool.query(
    `SELECT id, user_agent, ip, created_at, expires_at, revoked
     FROM sessions WHERE user_id=$1 ORDER BY created_at DESC LIMIT 50`,
    [req.user.id]
  );
  res.json({ sessions: rows });
});

router.delete('/me/sessions/:id', async (req, res) => {
  if (!req.user) return res.status(401).json({ error: 'Unauthorized' });
  await pool.query(
    'UPDATE sessions SET revoked=TRUE WHERE id=$1 AND user_id=$2',
    [req.params.id, req.user.id]
  );
  res.json({ success: true });
});

router.get('/me/login-history', async (req, res) => {
  if (!req.user) return res.status(401).json({ error: 'Unauthorized' });
  const { rows } = await pool.query(
    'SELECT ip, user_agent, created_at FROM login_events WHERE user_id=$1 ORDER BY created_at DESC LIMIT 30',
    [req.user.id]
  );
  res.json({ events: rows });
});

function publicUser(u) {
  return {
    id: u.id, full_name: u.full_name, email: u.email, username: u.username,
    public_key: u.public_key, totp_enabled: u.totp_enabled,
    login_notifications: u.login_notifications, is_admin: u.is_admin,
    created_at: u.created_at,
  };
}

module.exports = router;
