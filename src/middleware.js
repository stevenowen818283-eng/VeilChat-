const { pool } = require('../db');
const { hashToken } = require('./util');

exports.auth = async (req, res, next) => {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return next();
  const hash = hashToken(token);
  try {
    const u = await pool.query(
      `SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token_hash=$1 AND s.revoked=FALSE AND s.expires_at > NOW() AND u.banned=FALSE`,
      [hash]
    );
    if (u.rows[0]) { req.user = u.rows[0]; return next(); }
    const g = await pool.query(
      `SELECT id AS guest_session_id, participant_id FROM guest_sessions
       WHERE token_hash=$1 AND revoked=FALSE AND expires_at > NOW()`,
      [hash]
    );
    if (g.rows[0]) req.guest = g.rows[0];
  } catch (e) { /* ignore */ }
  next();
};

exports.requireUser = (req, res, next) => {
  if (!req.user) return res.status(401).json({ error: 'Authentication required' });
  next();
};

exports.requireAuth = (req, res, next) => {
  if (!req.user && !req.guest) return res.status(401).json({ error: 'Authentication required' });
  next();
};

exports.requireAdmin = (req, res, next) => {
  if (!req.user?.is_admin) return res.status(403).json({ error: 'Admin only' });
  next();
};

exports.loadParticipant = (chatIdParam = 'chatId') => async (req, res, next) => {
  const chatId = req.params[chatIdParam];
  const userId = req.user?.id || null;
  const pid = req.guest?.participant_id || null;
  const { rows } = await pool.query(
    `SELECT * FROM participants
     WHERE chat_id=$1 AND removed=FALSE
       AND (($2::uuid IS NOT NULL AND user_id=$2) OR ($3::uuid IS NOT NULL AND id=$3))`,
    [chatId, userId, pid]
  );
  if (!rows[0]) return res.status(403).json({ error: 'Not a participant of this chat' });
  req.participant = rows[0];
  next();
};
