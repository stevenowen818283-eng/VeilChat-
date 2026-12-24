const crypto = require('crypto');

exports.randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');
exports.hashToken = (t) => crypto.createHash('sha256').update(t).digest('hex');

exports.safeJson = (o) => {
  try { return JSON.parse(o); } catch { return null; }
};

exports.sanitize = (s, max = 200) => {
  if (typeof s !== 'string') return '';
  return s.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, max);
};

exports.isEmail = (s) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s || '');
exports.isUsername = (s) => /^[a-zA-Z0-9_.]{3,32}$/.test(s || '');
