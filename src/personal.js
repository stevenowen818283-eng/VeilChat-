const express = require('express');
const { pool } = require('../db');
const { requireUser } = require('./middleware');
const { randomToken, hashToken, sanitize } = require('./util');

const router = express.Router();

router.get('/u/:username', async (req, res) => {
  const { username } = req.params;
  const deviceToken = req.headers['x-device-token'] || null;

  const { rows } = await pool.query(
    `SELECT id, username, full_name, public_key FROM users
     WHERE username=$1 AND registered=TRUE AND banned=FALSE`,
    [username]
  );
  const owner = rows[0];
  if (!owner) return res.status(404).json({ error: 'User not found' });
  if (!owner.public_key) return res.status(400).json({ error: 'Owner has no encryption key yet' });

  if (deviceToken) {
    const hash = hashToken(deviceToken);
    const { rows: existingRows } = await pool.query(
      `SELECT p.id AS participant_id, p.chat_id, p.display_name, c.name AS chat_name, c.key_version
       FROM guest_sessions g
       JOIN participants p ON p.id = g.participant_id
       JOIN chats c ON c.id = p.chat_id
       WHERE g.token_hash=$1 AND g.revoked=FALSE AND g.expires_at > NOW()
         AND c.owner_id=$2 AND p.removed=FALSE
       ORDER BY g.created_at DESC LIMIT 1`,
      [hash, owner.id]
    );
    if (existingRows[0]) {
      const e = existingRows[0];
      return res.json({
        owner: { username: owner.username, full_name: owner.full_name, public_key: owner.public_key },
        existing: {
          participant_id: e.participant_id,
          chat_id: e.chat_id,
          chat_name: e.chat_name,
          key_version: e.key_version,
          display_name: e.display_name,
        },
      });
    }
  }

  res.json({
    owner: { username: owner.username, full_name: owner.full_name, public_key: owner.public_key },
    existing: null,
  });
});

router.post('/u/:username/start', async (req, res) => {
  const { username } = req.params;
  const { display_name, guest_public_key, wrapped_chat_key_owner, wrapped_chat_key_guest, device_token } = req.body;

  if (!display_name || !guest_public_key || !wrapped_chat_key_owner || !wrapped_chat_key_guest) {
    return res.status(400).json({ error: 'Missing fields' });
  }
  const name = sanitize(display_name, 60) || 'Guest';

  const { rows: ownerRows } = await pool.query(
    `SELECT id, full_name, public_key FROM users WHERE username=$1 AND registered=TRUE AND banned=FALSE`,
    [username]
  );
  const owner = ownerRows[0];
  if (!owner) return res.status(404).json({ error: 'User not found' });
  if (!owner.public_key) return res.status(400).json({ error: 'Owner has no public key' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    let participantId = null;
    let chatId = null;
    let guestToken = null;
    let chatName = null;
    let keyVersion = 1;
    let isNewChat = false;

    if (device_token) {
      const hash = hashToken(device_token);
      const existing = await client.query(
        `SELECT p.id AS participant_id, p.chat_id, c.name AS chat_name, c.key_version
         FROM guest_sessions g
         JOIN participants p ON p.id = g.participant_id
         JOIN chats c ON c.id = p.chat_id
         WHERE g.token_hash=$1 AND g.revoked=FALSE AND g.expires_at > NOW()
           AND c.owner_id=$2 AND p.removed=FALSE
         LIMIT 1`,
        [hash, owner.id]
      );
      if (existing.rows[0]) {
        const e = existing.rows[0];
        participantId = e.participant_id;
        chatId = e.chat_id;
        chatName = e.chat_name;
        keyVersion = e.key_version;
        guestToken = device_token;
        await client.query(
          'UPDATE participants SET wrapped_chat_key=$1, display_name=$2 WHERE id=$3',
          [wrapped_chat_key_guest, name, participantId]
        );
      }
    }

    if (!chatId) {
      isNewChat = true;
      const chatInsert = await client.query(
        `INSERT INTO chats (owner_id, name, key_version, guest_access, read_receipts, max_participants)
         VALUES ($1, $2, 1, TRUE, TRUE, 2) RETURNING id, name, key_version`,
        [owner.id, `${owner.full_name} ↔ ${name}`]
      );
      chatId = chatInsert.rows[0].id;
      chatName = chatInsert.rows[0].name;
      keyVersion = chatInsert.rows[0].key_version;

      await client.query(
        `INSERT INTO participants (chat_id, user_id, display_name, public_key, wrapped_chat_key, role)
         VALUES ($1,$2,$3,$4,$5,'owner')`,
        [chatId, owner.id, owner.full_name, owner.public_key, wrapped_chat_key_owner]
      );

      const guestPart = await client.query(
        `INSERT INTO participants (chat_id, user_id, display_name, public_key, wrapped_chat_key, role)
         VALUES ($1, NULL, $2, $3, $4, 'member') RETURNING id`,
        [chatId, name, guest_public_key, wrapped_chat_key_guest]
      );
      participantId = guestPart.rows[0].id;

      guestToken = randomToken(32);
      const expires = new Date(Date.now() + (Number(process.env.GUEST_SESSION_TTL_DAYS) || 30) * 86400000);
      await client.query(
        `INSERT INTO guest_sessions (participant_id, token_hash, expires_at)
         VALUES ($1,$2,$3)`,
        [participantId, hashToken(guestToken), expires]
      );
    }

    await client.query('COMMIT');

    // Notify owner's dashboard in real time
    if (isNewChat) {
      const io = req.app.get('io');
      if (io) {
        io.to(`user:${owner.id}`).emit('chat:created', {
          chatId,
          chatName,
          guestName: name,
          createdAt: new Date().toISOString(),
        });
      }
    }

    res.json({
      chat: { id: chatId, name: chatName, key_version: keyVersion },
      participant_id: participantId,
      guest_token: guestToken,
      display_name: name,
    });
  } catch (e) {
    await client.query('ROLLBACK');
    console.error(e);
    res.status(500).json({ error: 'Start failed' });
  } finally {
    client.release();
  }
});

router.get('/mine', requireUser, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT c.id, c.name, c.created_at, c.key_version,
            (SELECT COUNT(*)::int FROM messages m WHERE m.chat_id=c.id AND m.deleted=FALSE) AS message_count,
            (SELECT COUNT(*)::int FROM participants p WHERE p.chat_id=c.id AND p.removed=FALSE) AS participant_count,
            (SELECT display_name FROM participants p WHERE p.chat_id=c.id AND p.role='member' AND p.removed=FALSE LIMIT 1) AS guest_name
     FROM chats c
     WHERE c.owner_id=$1 AND c.max_participants=2
     ORDER BY c.created_at DESC`,
    [req.user.id]
  );
  res.json({ chats: rows });
});

module.exports = router;
