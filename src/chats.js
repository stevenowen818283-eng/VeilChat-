const express = require('express');
const { pool } = require('../db');
const { requireAuth, requireUser, loadParticipant } = require('./middleware');
const { sanitize } = require('./util');

const router = express.Router();

router.get('/', requireAuth, async (req, res) => {
  const userId = req.user?.id || null;
  const pid = req.guest?.participant_id || null;
  const { rows } = await pool.query(
    `SELECT c.*, p.id AS my_participant_id, p.role AS my_role, p.blocked AS my_blocked,
       (SELECT COUNT(*) FROM participants WHERE chat_id=c.id AND removed=FALSE)::int AS participant_count,
       (SELECT COUNT(*) FROM messages m WHERE m.chat_id=c.id AND m.deleted=FALSE)::int AS message_count
     FROM chats c
     JOIN participants p ON p.chat_id = c.id
     WHERE p.removed=FALSE
       AND (($1::uuid IS NOT NULL AND p.user_id=$1) OR ($2::uuid IS NOT NULL AND p.id=$2))
     ORDER BY c.created_at DESC`,
    [userId, pid]
  );
  res.json({ chats: rows });
});

router.post('/', requireUser, async (req, res) => {
  const { name, wrapped_chat_key, max_participants, temporary } = req.body;
  if (!name || !wrapped_chat_key) return res.status(400).json({ error: 'Name and key required' });
  if (!req.user.public_key) return res.status(400).json({ error: 'Encryption keys not set up' });

  const { rows } = await pool.query(
    `INSERT INTO chats (owner_id, name, max_participants, temporary)
     VALUES ($1,$2,$3,$4) RETURNING *`,
    [req.user.id, sanitize(name, 80), Math.min(Number(max_participants) || 50, 200), !!temporary]
  );
  const chat = rows[0];
  await pool.query(
    `INSERT INTO participants (chat_id, user_id, display_name, public_key, wrapped_chat_key, role)
     VALUES ($1,$2,$3,$4,$5,'owner')`,
    [chat.id, req.user.id, req.user.full_name, req.user.public_key, wrapped_chat_key]
  );
  res.json({ chat });
});

router.get('/:id', requireAuth, loadParticipant('id'), async (req, res) => {
  const { rows: chatRows } = await pool.query('SELECT * FROM chats WHERE id=$1', [req.params.id]);
  const { rows: partRows } = await pool.query(
    `SELECT id, user_id, display_name, public_key, role, blocked, joined_at, last_read_at
     FROM participants WHERE chat_id=$1 AND removed=FALSE ORDER BY joined_at`,
    [req.params.id]
  );
  const { rows: inviteRows } = await pool.query(
    `SELECT id, code, expires_at, max_uses, uses, one_time, revoked, created_at
     FROM invites WHERE chat_id=$1 AND revoked=FALSE ORDER BY created_at DESC`,
    [req.params.id]
  );
  res.json({
    chat: chatRows[0],
    my_participant: {
      id: req.participant.id,
      role: req.participant.role,
      wrapped_chat_key: req.participant.wrapped_chat_key,
      key_version: req.participant.key_version,
    },
    participants: partRows,
    invites: inviteRows,
  });
});

router.patch('/:id', requireAuth, loadParticipant('id'), async (req, res) => {
  const isOwner = req.participant.role === 'owner';
  const fields = ['name', 'closed', 'guest_access', 'read_receipts', 'disappearing_seconds', 'max_participants'];
  const updates = {};
  for (const f of fields) {
    if (req.body[f] !== undefined) updates[f] = req.body[f];
  }
  if (!Object.keys(updates).length) return res.status(400).json({ error: 'Nothing to update' });

  // Only owner can change most settings
  if (!isOwner) {
    const allowedForMembers = ['disappearing_seconds'];
    for (const k of Object.keys(updates)) {
      if (!allowedForMembers.includes(k))
        return res.status(403).json({ error: `Only the owner can change ${k}` });
    }
  }
  if (updates.name) updates.name = sanitize(updates.name, 80);
  if (updates.disappearing_seconds !== undefined)
    updates.disappearing_seconds = Math.max(0, Math.min(Number(updates.disappearing_seconds) || 0, 7 * 86400));

  const keys = Object.keys(updates);
  const vals = keys.map(k => updates[k]);
  const setSql = keys.map((k, i) => `${k} = $${i + 1}`).join(', ');
  await pool.query(`UPDATE chats SET ${setSql} WHERE id = $${keys.length + 1}`, [...vals, req.params.id]);

  // If disappearing messages changed, existing unexpired messages are affected going forward only
  res.json({ success: true });
});

router.delete('/:id', requireAuth, loadParticipant('id'), async (req, res) => {
  if (req.participant.role !== 'owner') return res.status(403).json({ error: 'Only the owner can delete' });
  await pool.query('DELETE FROM chats WHERE id=$1', [req.params.id]);
  res.json({ success: true });
});

router.get('/:id/participants', requireAuth, loadParticipant('id'), async (req, res) => {
  const { rows } = await pool.query(
    `SELECT id, user_id, display_name, public_key, role, blocked, joined_at, last_read_at
     FROM participants WHERE chat_id=$1 AND removed=FALSE ORDER BY joined_at`,
    [req.params.id]
  );
  res.json({ participants: rows });
});

router.patch('/:id/participants/:pid', requireAuth, loadParticipant('id'), async (req, res) => {
  if (req.participant.role !== 'owner') return res.status(403).json({ error: 'Owner only' });
  const { blocked, removed } = req.body;
  if (blocked !== undefined) {
    await pool.query('UPDATE participants SET blocked=$1 WHERE id=$2 AND chat_id=$3',
      [!!blocked, req.params.pid, req.params.id]);
  }
  if (removed === true) {
    await pool.query('UPDATE participants SET removed=TRUE WHERE id=$1 AND chat_id=$2',
      [req.params.pid, req.params.id]);
    // Revoke guest sessions
    await pool.query('UPDATE guest_sessions SET revoked=TRUE WHERE participant_id=$1', [req.params.pid]);
  }
  res.json({ success: true });
});

/* Key rotation: owner generates new chatKey and uploads wrapped keys for everyone */
router.post('/:id/rotate-key', requireAuth, loadParticipant('id'), async (req, res) => {
  if (req.participant.role !== 'owner') return res.status(403).json({ error: 'Owner only' });
  const { key_version, wrapped_keys } = req.body;
  if (!Array.isArray(wrapped_keys) || !key_version)
    return res.status(400).json({ error: 'key_version and wrapped_keys required' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('UPDATE chats SET key_version=$1 WHERE id=$2', [key_version, req.params.id]);
    for (const wk of wrapped_keys) {
      await client.query(
        'UPDATE participants SET wrapped_chat_key=$1, key_version=$2 WHERE id=$3 AND chat_id=$4',
        [wk.wrapped_chat_key, key_version, wk.participant_id, req.params.id]
      );
    }
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK');
    return res.status(500).json({ error: 'Rotation failed' });
  } finally {
    client.release();
  }

  const io = req.app.get('io');
  io.to(`chat:${req.params.id}`).emit('key_rotated', { key_version });
  res.json({ success: true });
});

/* Participant uploads their own wrapped key (for key rotation refresh) */
router.post('/:id/my-key', requireAuth, loadParticipant('id'), async (req, res) => {
  const { wrapped_chat_key } = req.body;
  if (!wrapped_chat_key) return res.status(400).json({ error: 'wrapped_chat_key required' });
  await pool.query(
    'UPDATE participants SET wrapped_chat_key=$1 WHERE id=$2',
    [wrapped_chat_key, req.participant.id]
  );
  res.json({ success: true });
});

module.exports = router;
