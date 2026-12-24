const express = require('express');
const { pool } = require('../db');
const { requireAuth, loadParticipant } = require('./middleware');

const router = express.Router();

router.get('/:chatId/messages', requireAuth, loadParticipant('chatId'), async (req, res) => {
  const limit = Math.min(Number(req.query.limit) || 50, 200);
  const before = req.query.before;
  const params = [req.params.chatId, limit];
  let where = 'chat_id=$1 AND deleted=FALSE';
  if (before) { params.push(before); where += ` AND created_at < $${params.length}`; }

  const { rows } = await pool.query(
    `SELECT id, chat_id, sender_id, sender_name, type, ciphertext, iv, media_id,
            reply_to, key_version, created_at, expires_at
     FROM messages WHERE ${where}
     ORDER BY created_at DESC LIMIT $2`,
    params
  );
  res.json({ messages: rows.reverse() });
});

router.post('/:chatId/messages', requireAuth, loadParticipant('chatId'), async (req, res) => {
  if (req.participant.blocked) return res.status(403).json({ error: 'You are blocked' });
  const { ciphertext, iv, type, media_id, reply_to, key_version } = req.body;
  if (!ciphertext || !iv) return res.status(400).json({ error: 'Ciphertext required' });

  // disappearing
  const { rows: chatRows } = await pool.query(
    'SELECT disappearing_seconds FROM chats WHERE id=$1', [req.params.chatId]
  );
  const disappearing = chatRows[0]?.disappearing_seconds || 0;
  const expires = disappearing > 0 ? new Date(Date.now() + disappearing * 1000) : null;

  const { rows } = await pool.query(
    `INSERT INTO messages
      (chat_id, sender_id, sender_name, type, ciphertext, iv, media_id, reply_to, key_version, expires_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
     RETURNING id, chat_id, sender_id, sender_name, type, ciphertext, iv, media_id,
               reply_to, key_version, created_at, expires_at`,
    [req.params.chatId, req.participant.id, req.participant.display_name,
     type || 'text', ciphertext, iv, media_id || null, reply_to || null,
     key_version || req.participant.key_version, expires]
  );
  const message = rows[0];

  const io = req.app.get('io');
  io.to(`chat:${req.params.chatId}`).emit('message:new', message);

  res.json({ message });
});

router.delete('/:chatId/messages/:mid', requireAuth, loadParticipant('chatId'), async (req, res) => {
  const { rows } = await pool.query(
    'SELECT * FROM messages WHERE id=$1 AND chat_id=$2', [req.params.mid, req.params.chatId]
  );
  const msg = rows[0];
  if (!msg) return res.status(404).json({ error: 'Not found' });
  if (msg.sender_id !== req.participant.id && req.participant.role !== 'owner')
    return res.status(403).json({ error: 'Cannot delete this message' });

  await pool.query('UPDATE messages SET deleted=TRUE WHERE id=$1', [msg.id]);
  const io = req.app.get('io');
  io.to(`chat:${req.params.chatId}`).emit('message:deleted', { id: msg.id });
  res.json({ success: true });
});

router.post('/:chatId/read', requireAuth, loadParticipant('chatId'), async (req, res) => {
  const { message_id } = req.body;
  await pool.query('UPDATE participants SET last_read_at=NOW() WHERE id=$1', [req.participant.id]);
  if (message_id) {
    const io = req.app.get('io');
    io.to(`chat:${req.params.chatId}`).emit('message:read', {
      participant_id: req.participant.id,
      display_name: req.participant.display_name,
      message_id,
      at: new Date().toISOString(),
    });
  }
  res.json({ success: true });
});

/* Report a message */
router.post('/:chatId/report', requireAuth, loadParticipant('chatId'), async (req, res) => {
  const { message_id, reason } = req.body;
  await pool.query(
    `INSERT INTO reports (reporter_user_id, chat_id, message_id, reason)
     VALUES ($1,$2,$3,$4)`,
    [req.user?.id || null, req.params.chatId, message_id || null, reason || '']
  );
  res.json({ success: true });
});

module.exports = router;
