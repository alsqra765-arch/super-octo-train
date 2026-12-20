'use strict';
require('dotenv').config();

const fs = require('fs');
const path = require('path');
const http = require('http');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const { Pool } = require('pg');
const Redis = require('ioredis');
const { Server } = require('socket.io');
const { createAdapter } = require('@socket.io/redis-adapter');

const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET || 'CHANGE_ME_TO_A_LONG_RANDOM_SECRET';
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'alsqra765@gmail.com').toLowerCase();
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || `http://localhost:${PORT}`).replace(/\/+$/, '');
const UPLOAD_DIR = path.join(__dirname, 'uploads', 'sfx');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

// PostgreSQL pool
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

// Redis pub/sub + presence
const redis = new Redis(process.env.REDIS_URL || 'redis://redis:6379');
const pubClient = redis.duplicate();
const subClient = redis.duplicate();

// Optional Firebase Admin (FCM push notifications)
let fcmEnabled = false;
let admin = null;
const saPath = process.env.FIREBASE_SERVICE_ACCOUNT || path.join(__dirname, 'serviceAccountKey.json');
if (fs.existsSync(saPath)) {
  try {
    admin = require('firebase-admin');
    admin.initializeApp({
      credential: admin.credential.cert(require(saPath))
    });
    fcmEnabled = true;
    console.log('[FCM] Firebase Admin initialized successfully.');
  } catch (err) {
    console.warn('[FCM] Disabled:', err.message);
  }
} else {
  console.log('[FCM] serviceAccountKey.json not found — running Socket.IO only.');
}

function normUser(raw) {
  return String(raw || '').replace(/^@/, '').replace(/\s+/g, ' ').trim().toLowerCase();
}
function canonicalPair(a, b) {
  return a < b ? [a, b] : [b, a];
}
function signToken(u) {
  return jwt.sign({ uid: u.id, username: u.username, isAdmin: !!u.is_admin }, JWT_SECRET, { expiresIn: '90d' });
}
function requireAuth(req, res, next) {
  const hdr = req.headers.authorization || '';
  const tok = hdr.startsWith('Bearer ') ? hdr.slice(7) : '';
  if (!tok) return res.status(401).json({ error: 'AUTH_REQUIRED' });
  try {
    req.user = jwt.verify(tok, JWT_SECRET);
    return next();
  } catch {
    return res.status(401).json({ error: 'INVALID_TOKEN' });
  }
}

const app = express();
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(cors({ origin: process.env.CORS_ORIGIN || '*' }));
app.use(express.json({ limit: '2mb' }));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: process.env.CORS_ORIGIN || '*' },
  transports: ['websocket', 'polling']
});
io.adapter(createAdapter(pubClient, subClient));

// Authenticate WebSocket connections with JWT
io.use((socket, next) => {
  const tok = socket.handshake.auth && socket.handshake.auth.token;
  if (!tok) return next(new Error('AUTH_REQUIRED'));
  try {
    socket.user = jwt.verify(tok, JWT_SECRET);
    return next();
  } catch {
    return next(new Error('INVALID_TOKEN'));
  }
});

async function isOnline(uid) {
  const val = await redis.hget('presence:online', uid);
  return !!val;
}

async function sendPushIfOffline(toUid, title, body, data = {}) {
  if (!fcmEnabled || !admin) return;
  if (await isOnline(toUid)) return;
  const { rows } = await pool.query('SELECT fcm_token FROM device_tokens WHERE uid = $1', [toUid]);
  if (!rows.length) return;
  const tokens = rows.map(r => r.fcm_token);
  try {
    await admin.messaging().sendEachForMulticast({
      tokens,
      notification: { title, body },
      data: Object.fromEntries(Object.entries(data).map(([k, v]) => [k, String(v)]))
    });
  } catch (err) {
    console.warn('[FCM] Send error:', err.message);
  }
}

function emitToUser(uid, event, payload) {
  io.to(`user:${uid}`).emit(event, payload);
}

io.on('connection', async (socket) => {
  const uid = socket.user.uid;
  socket.join(`user:${uid}`);
  await redis.hset('presence:online', uid, Date.now().toString());
  await pool.query('UPDATE users SET last_seen_at = NOW() WHERE id = $1', [uid]).catch(() => {});

  socket.on('table:invite', (payload) => {
    if (payload && payload.toUid) {
      emitToUser(payload.toUid, 'table:invite', { ...payload, fromUid: uid, ts: Date.now() });
    }
  });

  socket.on('disconnect', async () => {
    const room = io.sockets.adapter.rooms.get(`user:${uid}`);
    if (!room || room.size === 0) {
      await redis.hdel('presence:online', uid);
    }
  });
});

// ==================== HEALTH ====================
app.get('/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    await redis.ping();
    res.json({ ok: true, fcm: fcmEnabled, ts: Date.now() });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// ==================== AUTH ====================
app.post('/api/auth/register', async (req, res) => {
  try {
    const username = String(req.body.username || '').replace(/^@/, '').trim();
    const nickname = String(req.body.nickname || username).trim();
    const email = req.body.email ? String(req.body.email).trim().toLowerCase() : null;
    const password = String(req.body.password || '');
    const uNorm = normUser(username);
    if (!uNorm || password.length < 4) {
      return res.status(400).json({ error: 'INVALID_INPUT' });
    }
    const hash = await bcrypt.hash(password, 10);
    const isAdmin = email === ADMIN_EMAIL;
    const { rows } = await pool.query(
      `INSERT INTO users (email, username, username_norm, nickname, password_hash, is_admin)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id, email, username, nickname, is_admin, gems, created_at`,
      [email, username, uNorm, nickname, hash, isAdmin]
    );
    const user = rows[0];
    res.status(201).json({ token: signToken(user), user });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'USER_EXISTS' });
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const identifier = String(req.body.identifier || req.body.username || req.body.email || '').trim();
    const password = String(req.body.password || '');
    const idNorm = normUser(identifier);
    const { rows } = await pool.query(
      `SELECT id, email, username, nickname, password_hash, is_admin, gems, created_at
       FROM users
       WHERE username_norm = $1 OR LOWER(COALESCE(email, '')) = $1
       LIMIT 1`,
      [idNorm]
    );
    const u = rows[0];
    if (!u || !(await bcrypt.compare(password, u.password_hash))) {
      return res.status(401).json({ error: 'INVALID_CREDENTIALS' });
    }
    delete u.password_hash;
    res.json({ token: signToken(u), user: u });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/devices/token', requireAuth, async (req, res) => {
  const token = String(req.body.fcmToken || '').trim();
  if (!token) return res.status(400).json({ error: 'MISSING_TOKEN' });
  await pool.query(
    `INSERT INTO device_tokens (uid, fcm_token, platform, updated_at)
     VALUES ($1, $2, $3, NOW())
     ON CONFLICT (uid, fcm_token) DO UPDATE SET updated_at = NOW()`,
    [req.user.uid, token, String(req.body.platform || 'android')]
  );
  res.json({ ok: true });
});

// ==================== AUTHORITATIVE FRIEND SYSTEM ====================
async function getFriendState(uid) {
  const friendsQ = pool.query(
    `SELECT u.id, u.username, u.nickname, f.created_at
     FROM friends f
     JOIN users u ON u.id = CASE WHEN f.user_a = $1 THEN f.user_b ELSE f.user_a END
     WHERE f.user_a = $1 OR f.user_b = $1
     ORDER BY f.created_at DESC`,
    [uid]
  );
  const incQ = pool.query(
    `SELECT r.id, u.id AS uid, u.username, u.nickname, r.created_at
     FROM friend_requests r
     JOIN users u ON u.id = r.from_uid
     WHERE r.to_uid = $1 AND r.status = 'pending'
     ORDER BY r.created_at DESC`,
    [uid]
  );
  const sentQ = pool.query(
    `SELECT r.id, u.id AS uid, u.username, u.nickname, r.created_at
     FROM friend_requests r
     JOIN users u ON u.id = r.to_uid
     WHERE r.from_uid = $1 AND r.status = 'pending'
     ORDER BY r.created_at DESC`,
    [uid]
  );
  const [fRes, iRes, sRes] = await Promise.all([friendsQ, incQ, sentQ]);
  const onlineMap = await redis.hgetall('presence:online');
  return {
    friends: fRes.rows.map(r => ({ ...r, online: !!onlineMap[r.id] })),
    incomingRequests: iRes.rows,
    sentRequests: sRes.rows
  };
}

app.get('/api/friends/state', requireAuth, async (req, res) => {
  res.json(await getFriendState(req.user.uid));
});

async function resolveTargetUser(target) {
  const norm = normUser(target);
  const { rows } = await pool.query(
    `SELECT id, username, nickname FROM users
     WHERE id::text = $1 OR username_norm = $2 OR LOWER(nickname) = $2
     LIMIT 1`,
    [String(target || ''), norm]
  );
  return rows[0] || null;
}

app.post('/api/friends/request', requireAuth, async (req, res) => {
  const client = await pool.connect();
  try {
    const me = req.user.uid;
    const targetUser = await resolveTargetUser(req.body.target || req.body.toUid || req.body.username);
    if (!targetUser) return res.status(404).json({ error: 'USER_NOT_FOUND' });
    if (targetUser.id === me) return res.status(400).json({ error: 'SELF_REQUEST' });

    await client.query('BEGIN');
    const [a, b] = canonicalPair(me, targetUser.id);
    const alreadyF = await client.query('SELECT 1 FROM friends WHERE user_a=$1 AND user_b=$2', [a, b]);
    if (alreadyF.rowCount) {
      await client.query('ROLLBACK');
      return res.json({ status: 'already_friends', friend: targetUser });
    }

    // If target already sent us a pending request -> auto-accept atomically!
    const reverse = await client.query(
      `SELECT id FROM friend_requests WHERE from_uid=$1 AND to_uid=$2 AND status='pending'`,
      [targetUser.id, me]
    );
    if (reverse.rowCount) {
      await client.query(`INSERT INTO friends (user_a, user_b) VALUES ($1, $2) ON CONFLICT DO NOTHING`, [a, b]);
      await client.query(`DELETE FROM friend_requests WHERE (from_uid=$1 AND to_uid=$2) OR (from_uid=$2 AND to_uid=$1)`, [me, targetUser.id]);
      await client.query('COMMIT');
      emitToUser(me, 'friend:accepted', { byUid: targetUser.id, username: targetUser.username, nickname: targetUser.nickname });
      emitToUser(targetUser.id, 'friend:accepted', { byUid: me, username: req.user.username });
      await sendPushIfOffline(targetUser.id, 'تم قبول طلب الصداقة', `أصبح ${req.user.username} صديقك الآن`, { type: 'friend_accepted' });
      return res.json({ status: 'accepted', friend: targetUser });
    }

    await client.query(
      `INSERT INTO friend_requests (from_uid, to_uid, status, updated_at)
       VALUES ($1, $2, 'pending', NOW())
       ON CONFLICT (from_uid, to_uid) DO UPDATE SET status='pending', updated_at=NOW()`,
      [me, targetUser.id]
    );
    const meRow = (await client.query('SELECT id, username, nickname FROM users WHERE id=$1', [me])).rows[0];
    await client.query('COMMIT');

    emitToUser(targetUser.id, 'friend:request', { from: meRow, ts: Date.now() });
    await sendPushIfOffline(targetUser.id, 'طلب صداقة جديد', `أرسل لك ${meRow.nickname} طلب صداقة`, { type: 'friend_request', fromUid: me });
    res.json({ status: 'pending', target: targetUser });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: err.message });
  } finally {
    client.release();
  }
});

app.post('/api/friends/accept', requireAuth, async (req, res) => {
  const client = await pool.connect();
  try {
    const me = req.user.uid;
    const fromUser = await resolveTargetUser(req.body.fromUid || req.body.target);
    if (!fromUser) return res.status(404).json({ error: 'USER_NOT_FOUND' });

    await client.query('BEGIN');
    const [a, b] = canonicalPair(me, fromUser.id);
    await client.query(`INSERT INTO friends (user_a, user_b) VALUES ($1, $2) ON CONFLICT DO NOTHING`, [a, b]);
    // Atomically delete BOTH directions so sentRequests(1) can NEVER stay stuck!
    await client.query(
      `DELETE FROM friend_requests WHERE (from_uid=$1 AND to_uid=$2) OR (from_uid=$2 AND to_uid=$1)`,
      [fromUser.id, me]
    );
    const meRow = (await client.query('SELECT id, username, nickname FROM users WHERE id=$1', [me])).rows[0];
    await client.query('COMMIT');

    emitToUser(fromUser.id, 'friend:accepted', { by: meRow, ts: Date.now() });
    emitToUser(me, 'friend:accepted', { by: fromUser, ts: Date.now() });
    await sendPushIfOffline(fromUser.id, 'تم قبول طلب صداقتك', `وافق ${meRow.nickname} على طلب صداقتك`, { type: 'friend_accepted', fromUid: me });
    res.json({ ok: true, state: await getFriendState(me) });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: err.message });
  } finally {
    client.release();
  }
});

app.post('/api/friends/reject', requireAuth, async (req, res) => {
  const me = req.user.uid;
  const fromUser = await resolveTargetUser(req.body.fromUid || req.body.target);
  if (!fromUser) return res.status(404).json({ error: 'USER_NOT_FOUND' });
  await pool.query(`DELETE FROM friend_requests WHERE from_uid=$1 AND to_uid=$2`, [fromUser.id, me]);
  emitToUser(fromUser.id, 'friend:rejected', { byUid: me, ts: Date.now() });
  res.json({ ok: true, state: await getFriendState(me) });
});

app.post('/api/friends/cancel', requireAuth, async (req, res) => {
  const me = req.user.uid;
  const toUser = await resolveTargetUser(req.body.toUid || req.body.target);
  if (!toUser) return res.status(404).json({ error: 'USER_NOT_FOUND' });
  await pool.query(`DELETE FROM friend_requests WHERE from_uid=$1 AND to_uid=$2`, [me, toUser.id]);
  emitToUser(toUser.id, 'friend:cancelled', { fromUid: me, ts: Date.now() });
  res.json({ ok: true, state: await getFriendState(me) });
});

app.post('/api/friends/unfriend', requireAuth, async (req, res) => {
  const me = req.user.uid;
  const other = await resolveTargetUser(req.body.targetUid || req.body.target);
  if (!other) return res.status(404).json({ error: 'USER_NOT_FOUND' });
  const [a, b] = canonicalPair(me, other.id);
  await pool.query(`DELETE FROM friends WHERE user_a=$1 AND user_b=$2`, [a, b]);
  emitToUser(other.id, 'friend:unfriended', { byUid: me, ts: Date.now() });
  res.json({ ok: true, state: await getFriendState(me) });
});

// ==================== GLOBAL PER-GAME SFX (ADMIN -> ALL USERS) ====================
const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname || '.mp3').toLowerCase() || '.mp3';
    const g = String(req.body.gameKey || 'table').replace(/[^a-z0-9_-]/gi, '_');
    const e = String(req.body.eventKey || 'fx').replace(/[^a-z0-9_-]/gi, '_');
    cb(null, `${g}__${e}__${Date.now()}${ext}`);
  }
});
const upload = multer({ storage, limits: { fileSize: 15 * 1024 * 1024 } });

app.get('/api/sfx', async (_req, res) => {
  const { rows } = await pool.query('SELECT game_key, event_key, file_url, updated_at FROM game_sfx');
  const map = {};
  for (const r of rows) map[`${r.game_key}::${r.event_key}`] = r.file_url;
  res.json({ map, count: rows.length });
});

app.post('/api/admin/sfx/upload', requireAuth, upload.single('file'), async (req, res) => {
  if (!req.user.isAdmin) return res.status(403).json({ error: 'ADMIN_ONLY' });
  const gameKey = String(req.body.gameKey || '').trim();
  const eventKey = String(req.body.eventKey || '').trim();
  if (!gameKey || !eventKey || !req.file) return res.status(400).json({ error: 'MISSING_FIELDS' });

  const fileUrl = `${PUBLIC_BASE_URL}/uploads/sfx/${req.file.filename}`;
  await pool.query(
    `INSERT INTO game_sfx (game_key, event_key, file_url, updated_by, updated_at)
     VALUES ($1, $2, $3, $4, NOW())
     ON CONFLICT (game_key, event_key) DO UPDATE SET file_url=$3, updated_by=$4, updated_at=NOW()`,
    [gameKey, eventKey, fileUrl, req.user.uid]
  );
  // Broadcast instantly to ALL connected players across ALL Node.js instances
  io.emit('sfx:updated', { key: `${gameKey}::${eventKey}`, gameKey, eventKey, fileUrl, ts: Date.now() });
  res.json({ ok: true, key: `${gameKey}::${eventKey}`, fileUrl });
});

async function initDatabase(retries = 10, delayMs = 2000) {
  const schemaPath = path.join(__dirname, 'schema.sql');
  if (!fs.existsSync(schemaPath)) {
    console.warn('[DB] schema.sql not found; skipping automatic schema init.');
    return;
  }
  const schemaSql = fs.readFileSync(schemaPath, 'utf8');
  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      await pool.query(schemaSql);
      console.log('[DB] schema.sql verified/initialized successfully.');
      return;
    } catch (err) {
      console.error(`[DB] Init attempt ${attempt}/${retries} failed:`, err.message);
      if (attempt === retries) throw err;
      await new Promise((r) => setTimeout(r, delayMs));
    }
  }
}

initDatabase()
  .then(() => {
    server.listen(PORT, '0.0.0.0', () => {
      console.log(`[GamesFolder Server] Listening on 0.0.0.0:${PORT}`);
    });
  })
  .catch((err) => {
    console.error('[DB] Fatal startup error:', err);
    process.exit(1);
  });
