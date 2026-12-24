const express = require('express');
const fs = require('fs');
const path = require('path');
const multer = require('multer');
const { pool } = require('../db');
const { requireAuth } = require('./middleware');

const router = express.Router();
const UPLOAD_DIR = process.env.UPLOAD_DIR || path.join(__dirname, '..', 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const upload = multer({
  storage: multer.diskStorage({
    destination: (_, __, cb) => cb(null, UPLOAD_DIR),
    filename: (_, file, cb) => cb(null, `${Date.now()}-${Math.random().toString(36).slice(2)}.bin`),
  }),
  limits: { fileSize: (Number(process.env.MAX_UPLOAD_MB) || 50) * 1024 * 1024 },
});

/* Upload encrypted media blob. Body contains: chatId, filename, mime, iv (encrypted with chatKey) */
router.post('/upload', requireAuth, upload.single('blob'), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file' });
  const { chatId, iv } = req.body;
  if (!chatId) return res.status(400).json({ error: 'chatId required' });

  // Verify participant
  const userId = req.user?.id || null;
  const pid = req.guest?.participant_id || null;
  const { rows: pRows } = await pool.query(
    `SELECT * FROM participants WHERE chat_id=$1 AND removed=FALSE
      AND (($2::uuid IS NOT NULL AND user_id=$2) OR ($3::uuid IS NOT NULL AND id=$3))`,
    [chatId, userId, pid]
  );
  if (!pRows[0]) {
    fs.unlink(req.file.path, () => {});
    return res.status(403).json({ error: 'Not a participant' });
  }

  const { rows } = await pool.query(
    `INSERT INTO media (chat_id, owner_id, filename, mime, size, blob_path, iv)
     VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
    [chatId, pRows[0].id, req.body.filename || 'file', req.body.mime || 'application/octet-stream',
     req.file.size, req.file.filename, iv || null]
  );
  res.json({ media_id: rows[0].id, size: req.file.size });
});

/* Download encrypted blob. Client decrypts locally. */
router.get('/:id', requireAuth, async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM media WHERE id=$1', [req.params.id]);
  const media = rows[0];
  if (!media) return res.status(404).json({ error: 'Not found' });

  const userId = req.user?.id || null;
  const pid = req.guest?.participant_id || null;
  const { rows: pRows } = await pool.query(
    `SELECT id FROM participants WHERE chat_id=$1 AND removed=FALSE
      AND (($2::uuid IS NOT NULL AND user_id=$2) OR ($3::uuid IS NOT NULL AND id=$3))`,
    [media.chat_id, userId, pid]
  );
  if (!pRows[0]) return res.status(403).json({ error: 'Not a participant' });

  const filePath = path.join(UPLOAD_DIR, media.blob_path);
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'Blob missing' });

  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('X-Media-Mime', media.mime || '');
  res.setHeader('X-Media-Name', encodeURIComponent(media.filename || ''));
  res.setHeader('X-Media-IV', media.iv || '');
  fs.createReadStream(filePath).pipe(res);
});

module.exports = router;
