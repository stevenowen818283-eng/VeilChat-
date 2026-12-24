const { pool } = require('../db');
const { hashToken } = require('./util');

function init(io) {
  io.use(async (socket, next) => {
    const token = socket.handshake.auth?.token;
    if (!token) return next(new Error('No token'));
    const hash = hashToken(token);
    try {
      const u = await pool.query(
        `SELECT u.id, u.full_name FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.token_hash=$1 AND s.revoked=FALSE AND s.expires_at > NOW() AND u.banned=FALSE`,
        [hash]
      );
      if (u.rows[0]) { socket.data.user = u.rows[0]; return next(); }
      const g = await pool.query(
        `SELECT g.participant_id, p.chat_id, p.display_name
         FROM guest_sessions g JOIN participants p ON p.id = g.participant_id
         WHERE g.token_hash=$1 AND g.revoked=FALSE AND g.expires_at > NOW()`,
        [hash]
      );
      if (g.rows[0]) { socket.data.guest = g.rows[0]; return next(); }
    } catch (e) {}
    next(new Error('Unauthorized'));
  });

  io.on('connection', (socket) => {
    if (socket.data.user) {
      socket.join(`user:${socket.data.user.id}`);
    }

    socket.on('chat:join', async (payload, ack) => {
      const chatId = payload?.chatId;
      if (!chatId) { if (typeof ack === 'function') ack({ ok: false }); return; }
      const userId = socket.data.user?.id || null;
      const pid = socket.data.guest?.participant_id || null;
      try {
        const { rows } = await pool.query(
          `SELECT id, display_name FROM participants
           WHERE chat_id=$1 AND removed=FALSE
             AND (($2::uuid IS NOT NULL AND user_id=$2) OR ($3::uuid IS NOT NULL AND id=$3))`,
          [chatId, userId, pid]
        );
        if (!rows[0]) {
          if (typeof ack === 'function') ack({ ok: false, error: 'Not a participant' });
          return;
        }
        socket.join(`chat:${chatId}`);
        socket.data.chatId = chatId;
        socket.data.participantId = rows[0].id;
        socket.data.displayName = rows[0].display_name;
        socket.to(`chat:${chatId}`).emit('presence:join', {
          participant_id: rows[0].id, display_name: rows[0].display_name,
        });
        if (typeof ack === 'function') ack({ ok: true, participant_id: rows[0].id });
      } catch (e) {
        if (typeof ack === 'function') ack({ ok: false });
      }
    });

    socket.on('chat:leave', ({ chatId }) => {
      if (chatId) socket.leave(`chat:${chatId}`);
    });

    socket.on('typing', ({ chatId, typing }) => {
      if (!socket.data.participantId || !chatId) return;
      socket.to(`chat:${chatId}`).emit('typing', {
        participant_id: socket.data.participantId,
        display_name: socket.data.displayName,
        typing: !!typing,
      });
    });

    socket.on('disconnect', () => {
      if (socket.data.chatId && socket.data.participantId) {
        socket.to(`chat:${socket.data.chatId}`).emit('presence:leave', {
          participant_id: socket.data.participantId,
        });
      }
    });
  });
}

module.exports = { init };
