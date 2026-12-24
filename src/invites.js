const express = require('express');
const { pool } = require('../db');
const { requireAuth, requireUser, loadParticipant } = require('./middleware');
const { randomToken, hashToken, sanitize } = require('./util');

const router = express.Router();

/* List invites for a chat (owner) */
router.get('/chats/:chatId/invites', requireAuth, loadParticipant('chatId'), async (req, res) => {
  if (req.participant.role !== 'owner') return res.status(403).json({ error: 'Owner only' });
  const { rows } = await pool.query(
    `SELECT id, code, expires_at, max_uses, uses, one_time, revoked, created_at
     FROM invites WHERE chat_id=$1 AND revoked=FALSE ORDER BY created_at DESC`,
    [req.params.chatId]
  );
  res.json({ invites: rows });
});

/* Create invite — client generates code + wrapped_key_for_invite */
router.post('/chats/:chatId/invites', requireAuth, loadParticipant('chatId'), async (req, res) => {
  if (req.participant.role !== 'owner') return res.status(403).json({ error: 'Owner only' });
  const { code, invite_salt, wrapped_key_for_invite, expires_at, max_uses, one_time } = req.body;
  if (!code || !invite_salt || !wrapped_key_for_invite)
    return res.status(400).json({ error: 'Missing invite material' });
  if (!/^[A-Za-z0-9_-]{16,64}$/.test(code))
    return res.status(400).json({ error: 'Invalid invite code format' });

  const { rows: chatRows } = await pool.query('SELECT key_version FROM chats WHERE id=$1', [req.params.chatId]);
  if (!chatRows[0]) return res.status(404).json({ error: 'Chat not found' });

  try {
    const { rows } = await pool.query(
      `INSERT INTO invites
        (chat_id, code, created_by, wrapped_key_for_invite, invite_salt, key_version, expires_at, max_uses, one_time)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
       RETURNING id, code, expires_at, max_uses, one_time, created_at`,
      [req.params.chatId, code, req.user.id, wrapped_key_for_invite, invite_salt,
       chatRows[0].key_version, expires_at || null,
       max_uses ? Number(max_uses) : null, !!one_time]
    );
    res.json({ invite: rows[0] });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Invite code collision, retry' });
    res.status(500).json({ error: 'Invite creation failed' });
  }
});

router.delete('/chats/:chatId/invites/:inviteId', requireAuth, loadParticipant('chatId'), async (req, res) => {
  if (req.participant.role !== 'owner') return res.status(403).json({ error: 'Owner only' });
  await pool.query(
    'UPDATE invites SET revoked=TRUE WHERE id=$1 AND chat_id=$2',
    [req.params.inviteId, req.params.chatId]
  );
  res.json({ success: true });
});

/* Public: check invite validity */
router.get('/:code', async (req, res) => {
  const { rows } = await pool.query(
    `SELECT i.*, c.name AS chat_name, c.guest_access, c.closed
     FROM invites i JOIN chats c ON c.id = i.chat_id
     WHERE i.code = $1`,
    [req.params.code]
  );
  const invite = rows[0];
  if (!invite) return res.status(404).json({ error: 'Invite not found' });
  if (invite.revoked) return res.status(410).json({ error: 'Invite revoked' });
  if (invite.expires_at && new Date(invite.expires_at) < new Date())
    return res.status(410).json({ error: 'Invite expired' });
  if (invite.one_time && invite.uses >= 1)
    return res.status(410).json({ error: 'Invite already used' });
  if (invite.max_uses && invite.uses >= invite.max_uses)
    return res.status(410).json({ error: 'Invite max uses reached' });
  if (invite.closed) return res.status(410).json({ error: 'Chat is closed' });

  res.json({
    chat_name: invite.chat_name,
    guest_access: invite.guest_access,
    requires_guest_restriction: !invite.guest_access,
    key_version: invite.key_version,
  });
});

/* Join via invite (guest OR registered user) */
router.post('/:code/join', async (req, res) => {
  const { display_name, public_key } = req.body;
  if (!display_name || !public_key)
    return res.status(400).json({ error: 'Display name and public key required' });
  const name = sanitize(display_name, 60) || 'Guest';

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const invRes = await client.query(
      `SELECT i.*, c.name AS chat_name, c.guest_access, c.closed, c.max_participants,
              c.key_version AS chat_key_version
       FROM invites i JOIN chats c ON c.id = i.chat_id
       WHERE i.code = $1 FOR UPDATE`,
      [req.params.code]
    );
    const invite = invRes.rows[0];
    if (!invite) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Invite not found' }); }
    if (invite.revoked) { await client.query('ROLLBACK'); return res.status(410).json({ error: 'Invite revoked' }); }
    if (invite.expires_at && new Date(invite.expires_at) < new Date())
      { await client.query('ROLLBACK'); return res.status(410).json({ error: 'Invite expired' }); }
    if (invite.one_time && invite.uses >= 1)
      { await client.query('ROLLBACK'); return res.status(410).json({ error: 'Invite already used' }); }
    if (invite.max_uses && invite.uses >= invite.max_uses)
      { await client.query('ROLLBACK'); return res.status(410).json({ error: 'Invite max uses reached' }); }
    if (invite.closed) { await client.query('ROLLBACK'); return res.status(410).json({ error: 'Chat is closed' }); }

    const partCount = await client.query(
      'SELECT COUNT(*)::int AS c FROM participants WHERE chat_id=$1 AND removed=FALSE', [invite.chat_id]
    );
    if (partCount.rows[0].c >= invite.max_participants)
      { await client.query('ROLLBACK'); return res.status(409).json({ error: 'Chat is full' }); }

    // Register participant
    const userId = req.user?.id || null;
    // If registered user, ensure they don't already have a participant row
    if (userId) {
      const existing = await client.query(
        'SELECT id FROM participants WHERE chat_id=$1 AND user_id=$2 AND removed=FALSE',
        [invite.chat_id, userId]
      );
      if (existing.rows[0]) {
        await client.query('ROLLBACK');
        return res.status(409).json({ error: 'Already a participant', participant_id: existing.rows[0].id });
      }
    }

    const partRes = await client.query(
      `INSERT INTO participants (chat_id, user_id, display_name, public_key, key_version, role)
       VALUES ($1,$2,$3,$4,$5,'member') RETURNING *`,
      [invite.chat_id, userId, userId ? (req.user.full_name) : name, public_key, invite.chat_key_version]
    );
    const participant = partRes.rows[0];

    // Increment uses
    await client.query('UPDATE invites SET uses = uses + 1 WHERE id=$1', [invite.id]);

    // Issue guest token if not authenticated
    let guestToken = null;
    if (!userId) {
      guestToken = randomToken(32);
      const expires = new Date(Date.now() + (Number(process.env.GUEST_SESSION_TTL_DAYS) || 30) * 86400000);
      await client.query(
        `INSERT INTO guest_sessions (participant_id, token_hash, expires_at)
         VALUES ($1,$2,$3)`,
        [participant.id, hashToken(guestToken), expires]
      );
    }

    await client.query('COMMIT');

    res.json({
      participant_id: participant.id,
      chat: { id: invite.chat_id, name: invite.chat_name, key_version: invite.chat_key_version },
      wrapped_key_for_invite: invite.wrapped_key_for_invite,
      invite_salt: invite.invite_salt,
      guest_token: guestToken,
      display_name: participant.display_name,
      user_id: userId,
    });
  } catch (e) {
    await client.query('ROLLBACK');
    console.error(e);
    res.status(500).json({ error: 'Join failed' });
  } finally {
    client.release();
  }
});

module.exports = router;
