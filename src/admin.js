const express = require('express');
const { pool } = require('../db');
const { requireUser, requireAdmin } = require('./middleware');

const router = express.Router();
router.use(requireUser, requireAdmin);

router.get('/stats', async (_, res) => {
  const [users, chats, messages, reports] = await Promise.all([
    pool.query('SELECT COUNT(*)::int AS c FROM users'),
    pool.query('SELECT COUNT(*)::int AS c FROM chats'),
    pool.query('SELECT COUNT(*)::int AS c FROM messages WHERE deleted=FALSE'),
    pool.query("SELECT COUNT(*)::int AS c FROM reports WHERE status='open'"),
  ]);
  res.json({
    users: users.rows[0].c,
    chats: chats.rows[0].c,
    messages: messages.rows[0].c,
    open_reports: reports.rows[0].c,
  });
});

router.get('/users', async (req, res) => {
  const { rows } = await pool.query(
    `SELECT id, full_name, email, username, is_admin, banned, registered, created_at, last_login
     FROM users ORDER BY created_at DESC LIMIT 200`
  );
  res.json({ users: rows });
});

router.patch('/users/:id', async (req, res) => {
  const { banned } = req.body;
  if (typeof banned !== 'boolean') return res.status(400).json({ error: 'banned must be boolean' });
  await pool.query('UPDATE users SET banned=$1 WHERE id=$2', [banned, req.params.id]);
  if (banned) await pool.query('UPDATE sessions SET revoked=TRUE WHERE user_id=$1', [req.params.id]);
  res.json({ success: true });
});

/* DELETE ACCOUNT — cascades chats/messages/participants */
router.delete('/users/:id', async (req, res) => {
  try {
    if (req.params.id === req.user.id)
      return res.status(400).json({ error: 'Cannot delete yourself' });

    const { rows: target } = await pool.query('SELECT is_admin FROM users WHERE id=$1', [req.params.id]);
    if (!target[0]) return res.status(404).json({ error: 'User not found' });
    if (target[0].is_admin) return res.status(403).json({ error: 'Cannot delete an admin' });

    await pool.query('DELETE FROM users WHERE id=$1', [req.params.id]);
    res.json({ success: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Delete failed' });
  }
});

router.get('/reports', async (req, res) => {
  const { rows } = await pool.query(
    `SELECT r.*, c.name AS chat_name FROM reports r
     LEFT JOIN chats c ON c.id = r.chat_id
     ORDER BY r.created_at DESC LIMIT 200`
  );
  res.json({ reports: rows });
});

router.post('/reports/:id/resolve', async (req, res) => {
  await pool.query("UPDATE reports SET status='resolved' WHERE id=$1", [req.params.id]);
  res.json({ success: true });
});

module.exports = router;
