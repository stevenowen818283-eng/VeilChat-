require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const compression = require('compression');
const http = require('http');
const path = require('path');
const fs = require('fs');
const { Server } = require('socket.io');

const { auth } = require('./src/middleware');
const authRoutes = require('./src/auth');
const chatRoutes = require('./src/chats');
const messageRoutes = require('./src/messages');
const inviteRoutes = require('./src/invites');
const mediaRoutes = require('./src/media');
const adminRoutes = require('./src/admin');
const personalRoutes = require('./src/personal');
const realtime = require('./src/realtime');
const { pool } = require('./db');

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: true, credentials: true },
  maxHttpBufferSize: 5 * 1024 * 1024,
});

const UPLOAD_DIR = process.env.UPLOAD_DIR || path.join(__dirname, 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

app.set('io', io);

/* Gzip compression */
app.use(compression({ threshold: 512 }));

app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(cors({ origin: true, credentials: true }));
app.use(cookieParser());
app.use(express.json({ limit: '4mb' }));
app.use(express.urlencoded({ extended: true, limit: '4mb' }));

/* Static files — HTML is NEVER cached so JS/CSS versions update immediately */
app.use(express.static(path.join(__dirname, 'public'), {
  extensions: ['html'],
  setHeaders: (res, filePath) => {
    if (filePath.endsWith('.html')) {
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
      res.setHeader('Pragma', 'no-cache');
      res.setHeader('Expires', '0');
    } else {
      res.setHeader('Cache-Control', 'public, max-age=604800, stale-while-revalidate=86400');
    }
  },
}));

app.use('/api/', rateLimit({ windowMs: 60_000, limit: 900, standardHeaders: true }));
app.use('/api/auth/', rateLimit({ windowMs: 60_000, limit: 120 }));

app.use(auth);

app.use('/api/auth', authRoutes);
app.use('/api/chats', chatRoutes);
app.use('/api/chats', messageRoutes);
app.use('/api/invites', inviteRoutes);
app.use('/api/media', mediaRoutes);
app.use('/api/admin', adminRoutes);
app.use('/api/personal', personalRoutes);

app.get('/api/health', (_, res) => res.json({ ok: true, name: 'VeilChat' }));

/* SPA fallbacks — always serve fresh index.html */
function sendIndex(req, res) {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
}
app.get('/join/:code', sendIndex);
app.get('/u/:username', sendIndex);
app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/') || req.path.startsWith('/join/') || req.path.startsWith('/u/')) return next();
  sendIndex(req, res);
});

realtime.init(io);

async function ensureAdmin() {
  const email = process.env.ADMIN_EMAIL;
  if (!email) return;
  const { rows } = await pool.query('SELECT id FROM users WHERE is_admin = TRUE LIMIT 1');
  if (rows.length) return;
  const bcrypt = require('bcryptjs');
  const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD || 'ChangeMeNow!', 12);
  await pool.query(
    `INSERT INTO users (full_name, email, username, password_hash, is_admin, registered)
     VALUES ($1,$2,$3,$4,TRUE,TRUE) ON CONFLICT DO NOTHING`,
    ['Administrator', email, process.env.ADMIN_USERNAME || 'admin', hash]
  );
  console.log(`👑 Admin created: ${email}`);
}

const PORT = process.env.PORT || 4000;
server.listen(PORT, async () => {
  await ensureAdmin();
  console.log(`🛡️  VeilChat running → ${process.env.PUBLIC_URL || `http://localhost:${PORT}`}`);
});
