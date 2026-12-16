'use strict';
/**
 * Jackaroo Gold online server — Socket.IO + REST.
 * Accounts (scrypt-hashed passwords, HMAC tokens), profiles, friends,
 * voice rooms (8 mic seats, chat, gifts), 2v2 game matchmaking/state sync,
 * reports to owner, owner admin endpoints (OWNER_SECRET), JSON persistence.
 * Deploy: see README.md (Render / Railway / Docker). NOT hosted by itself.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Server } = require('socket.io');

const PORT = Number(process.env.PORT) || 3000;
const OWNER_SECRET = process.env.OWNER_SECRET || '';
const TOKEN_SECRET = process.env.TOKEN_SECRET || crypto.randomBytes(32).toString('hex');
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const CORS_ORIGIN = process.env.CORS_ORIGIN || '*';
const MAX_CHAT = 300, MAX_NAME = 40;

// ---------- persistence ----------
const DEFAULT_CONFIG = { appName:'تاج جاكارو', appNameEn:'JACKAROO TAJ', slogan:'تاج جاكارو… العب، تكلم، واهدِ مثل الملوك', announcement:'تاج جاكارو… العب، تكلم، واهدِ مثل الملوك', heroImageUrl:'', theme:{bg:'#0a0a0a',card:'#1A3B32',gold:'#D6AE52',nav:'#0B211C'}, tabs:{home:'الرئيسية',rooms:'الغرف الصوتية',messages:'الرسائل',profile:'أنا'}, version:1, updatedAt:0 };
let db = { users: {}, rooms: {}, reports: [], seq: 100000, config: JSON.parse(JSON.stringify(DEFAULT_CONFIG)) };
try { if (fs.existsSync(DATA_FILE)) db = Object.assign(db, JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'))); } catch (e) { console.error('data load', e.message); }
let saveTimer = null;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    try { fs.writeFileSync(DATA_FILE + '.tmp', JSON.stringify(db)); fs.renameSync(DATA_FILE + '.tmp', DATA_FILE); }
    catch (e) { console.error('data save', e.message); }
  }, 150);
}

// ---------- helpers ----------
const clean = (v, max) => String(v == null ? '' : v).trim().slice(0, max);
const now = () => Date.now();
function hashPw(pw) { const salt = crypto.randomBytes(16).toString('hex'); return salt + ':' + crypto.scryptSync(pw, salt, 64).toString('hex'); }
function checkPw(pw, stored) {
  const [salt, h] = String(stored || '').split(':'); if (!salt || !h) return false;
  const calc = crypto.scryptSync(pw, salt, 64);
  return crypto.timingSafeEqual(calc, Buffer.from(h, 'hex'));
}
function makeToken(user) {
  const body = Buffer.from(JSON.stringify({ id: user.id, exp: now() + 30 * 864e5 })).toString('base64url');
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(body).digest('base64url');
  return body + '.' + sig;
}
function verifyToken(token) {
  try {
    const [body, sig] = String(token || '').split('.');
    const expect = crypto.createHmac('sha256', TOKEN_SECRET).update(body).digest('base64url');
    if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expect))) return null;
    const p = JSON.parse(Buffer.from(body, 'base64url').toString());
    if (p.exp < now()) return null;
    return db.users[p.id] || null;
  } catch { return null; }
}
const pub = u => u && ({ id: u.id, username: u.username, name: u.name, avatar: u.avatar || '👑', level: u.level || 1, vip: !!u.vip, coins: u.coins || 0, diamonds: u.diamonds || 0, friends: u.friends || [], banned: !!u.banned, createdAt: u.createdAt });
function roomPub(r) {
  return { id: r.id, code: r.code, name: r.name, hostId: r.hostId, hostName: r.hostName, category: r.category || 'جاكارو',
    members: Object.values(r.members || {}), seats: r.seats, mic: r.mic, createdAt: r.createdAt,
    online: Object.keys(r.members || {}).length };
}

// seed a public lobby room
if (!db.rooms['GOLD01']) db.rooms['GOLD01'] = { id: 'GOLD01', code: 'GOLD01', name: 'مجلس الجولد 👑', hostId: 'owner', hostName: 'المالك', category: 'جاكارو', members: {}, seats: Array(8).fill(null), mic: Array(8).fill(false), chat: [], createdAt: now() };

// ---------- HTTP ----------
function send(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': CORS_ORIGIN,
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Owner-Secret', 'Access-Control-Allow-Methods': 'GET,POST,PUT,OPTIONS' });
  res.end(JSON.stringify(obj));
}
function body(req) { return new Promise(r => { let d = ''; req.on('data', c => { d += c; if (d.length > 1e6) req.destroy(); }); req.on('end', () => { try { r(JSON.parse(d || '{}')); } catch { r({}); } }); }); }
const authUser = req => verifyToken((req.headers.authorization || '').replace(/^Bearer\s+/i, ''));
const isOwner = req => OWNER_SECRET && req.headers['x-owner-secret'] === OWNER_SECRET;

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x'); const p = url.pathname;
  if (req.method === 'OPTIONS') return send(res, 204, {});
  try {
    if (p === '/' || p === '/health') return send(res, 200, { ok: true, app: 'jackaroo-gold', version: '2.1.0', config:true, users: Object.keys(db.users).length, rooms: Object.keys(db.rooms).length, time: now() });

    if (p === '/api/config' && req.method === 'GET') {
      return send(res, 200, { ok:true, config: Object.assign({}, DEFAULT_CONFIG, db.config || {}) });
    }
    if (p === '/api/config' && req.method === 'PUT') {
      if (!isOwner(req)) return send(res, 403, { error: 'سر المالك غلط أو غير مضبوط OWNER_SECRET' });
      const b = await body(req); const c = Object.assign({}, DEFAULT_CONFIG, db.config || {});
      const str=(v,max)=>clean(v,max);
      if (b.appName != null) c.appName = str(b.appName,60) || c.appName;
      if (b.appNameEn != null) c.appNameEn = str(b.appNameEn,60);
      if (b.slogan != null) c.slogan = str(b.slogan,200);
      if (b.announcement != null) c.announcement = str(b.announcement,300);
      if (b.heroImageUrl != null) { const u=str(b.heroImageUrl,500); c.heroImageUrl = (!u || /^https:\/\//i.test(u)) ? u : c.heroImageUrl; }
      if (b.theme && typeof b.theme==='object') { c.theme=Object.assign({},c.theme); for (const k of ['bg','card','gold','nav']) if (/^#[0-9a-f]{6}$/i.test(String(b.theme[k]||''))) c.theme[k]=b.theme[k]; }
      if (b.tabs && typeof b.tabs==='object') { c.tabs=Object.assign({},c.tabs); for (const k of ['home','rooms','messages','profile']) if (b.tabs[k]) c.tabs[k]=str(b.tabs[k],30); }
      c.version=(Number(c.version)||1)+1; c.updatedAt=now(); db.config=c; save();
      try{ io.emit('config:update', c); }catch(e){}
      return send(res, 200, { ok:true, config:c });
    }
    if (p === '/api/register' && req.method === 'POST') {
      const b = await body(req);
      const username = clean(b.username, 30).toLowerCase(), name = clean(b.name || b.username, MAX_NAME), pw = String(b.password || '');
      if (!/^[a-z0-9_.]{3,30}$/.test(username)) return send(res, 400, { error: 'اسم المستخدم إنجليزي/أرقام 3-30' });
      if (pw.length < 6) return send(res, 400, { error: 'كلمة السر 6 أحرف على الأقل' });
      if (Object.values(db.users).some(u => u.username === username)) return send(res, 409, { error: 'اسم المستخدم مأخوذ' });
      const id = String(++db.seq);
      const user = { id, username, name, pass: hashPw(pw), avatar: clean(b.avatar, 8) || '👑', level: 1, vip: false, coins: 1000, diamonds: 10, friends: [], banned: false, createdAt: now() };
      db.users[id] = user; save();
      return send(res, 201, { token: makeToken(user), user: pub(user) });
    }
    if (p === '/api/login' && req.method === 'POST') {
      const b = await body(req);
      const user = Object.values(db.users).find(u => u.username === clean(b.username, 30).toLowerCase());
      if (!user || !checkPw(String(b.password || ''), user.pass)) return send(res, 401, { error: 'بيانات الدخول غلط' });
      if (user.banned) return send(res, 403, { error: 'الحساب محظور من المالك' });
      return send(res, 200, { token: makeToken(user), user: pub(user) });
    }
    if (p === '/api/me' && req.method === 'GET') { const u = authUser(req); return u ? send(res, 200, { user: pub(u) }) : send(res, 401, { error: 'سجل دخول أولاً' }); }
    if (p === '/api/profile' && req.method === 'POST') {
      const u = authUser(req); if (!u) return send(res, 401, { error: 'سجل دخول أولاً' });
      const b = await body(req);
      if (b.name) u.name = clean(b.name, MAX_NAME);
      if (b.avatar) u.avatar = clean(b.avatar, 8);
      save(); return send(res, 200, { user: pub(u) });
    }
    if (p === '/api/friends' && req.method === 'GET') {
      const u = authUser(req); if (!u) return send(res, 401, { error: 'سجل دخول أولاً' });
      return send(res, 200, { friends: (u.friends || []).map(id => pub(db.users[id])).filter(Boolean) });
    }
    if (p === '/api/friends/add' && req.method === 'POST') {
      const u = authUser(req); if (!u) return send(res, 401, { error: 'سجل دخول أولاً' });
      const b = await body(req);
      const target = db.users[clean(b.id, 20)] || Object.values(db.users).find(x => x.username === clean(b.username, 30).toLowerCase());
      if (!target || target.id === u.id) return send(res, 404, { error: 'ما لقينا هالحساب' });
      u.friends = u.friends || []; if (!u.friends.includes(target.id)) u.friends.push(target.id);
      save(); return send(res, 200, { friend: pub(target) });
    }
    if (p === '/api/rooms' && req.method === 'GET') return send(res, 200, { rooms: Object.values(db.rooms).map(roomPub) });
    if (p === '/api/rooms' && req.method === 'POST') {
      const u = authUser(req); if (!u) return send(res, 401, { error: 'سجل دخول أولاً' });
      const b = await body(req);
      const code = crypto.randomBytes(3).toString('hex').toUpperCase();
      const room = { id: code, code, name: clean(b.name, 50) || 'غرفة ' + u.name, hostId: u.id, hostName: u.name,
        category: clean(b.category, 20) || 'جاكارو', members: {}, seats: Array(8).fill(null), mic: Array(8).fill(false), chat: [], createdAt: now() };
      db.rooms[code] = room; save();
      io.emit('rooms:list', Object.values(db.rooms).map(roomPub));
      return send(res, 201, { room: roomPub(room) });
    }
    if (p === '/api/reports' && req.method === 'POST') {
      const u = authUser(req); const b = await body(req);
      const report = { id: 'R' + now().toString(36).toUpperCase(), by: u ? u.id : 'guest', byName: u ? u.name : clean(b.byName, MAX_NAME),
        targetId: clean(b.targetId, 20), targetName: clean(b.targetName, MAX_NAME), room: clean(b.room, 60),
        reason: clean(b.reason, 60), details: clean(b.details, 500), status: 'جديد', at: now() };
      db.reports.unshift(report); db.reports = db.reports.slice(0, 500); save();
      io.to('owner').emit('report:new', report);
      return send(res, 201, { report });
    }
    // owner admin
    if (p.startsWith('/api/admin/')) {
      if (!isOwner(req)) return send(res, 403, { error: 'سر المالك غلط أو غير مضبوط OWNER_SECRET' });
      if (p === '/api/admin/stats') return send(res, 200, { users: Object.keys(db.users).length, rooms: Object.keys(db.rooms).length, reports: db.reports.length, online: io.engine.clientsCount });
      if (p === '/api/admin/reports') return send(res, 200, { reports: db.reports });
      if (p === '/api/admin/users') return send(res, 200, { users: Object.values(db.users).map(pub) });
      if (p === '/api/admin/ban' && req.method === 'POST') {
        const b = await body(req); const t = db.users[clean(b.id, 20)];
        if (!t) return send(res, 404, { error: 'ما لقينا الحساب' });
        t.banned = b.banned !== false; save();
        io.to('user:' + t.id).emit('account:banned', { banned: t.banned });
        return send(res, 200, { user: pub(t) });
      }
      if (p === '/api/admin/report/close' && req.method === 'POST') {
        const b = await body(req); const r = db.reports.find(x => x.id === b.id);
        if (r) { r.status = clean(b.status, 20) || 'مغلق'; save(); }
        return send(res, 200, { report: r || null });
      }
    }
    return send(res, 404, { error: 'not found' });
  } catch (e) { console.error(e); return send(res, 500, { error: 'server error' }); }
});

// ---------- Socket.IO ----------
const io = new Server(server, { cors: { origin: CORS_ORIGIN, methods: ['GET', 'POST'] } });
const queue = []; // 2v2 matchmaking
const games = new Map();

io.use((socket, next) => {
  const user = verifyToken(socket.handshake.auth && socket.handshake.auth.token);
  socket.data.user = user; // may be null = guest (read-only rooms list)
  next();
});

io.on('connection', socket => {
  const user = socket.data.user;
  let roomCode = null;
  if (user) socket.join('user:' + user.id);
  socket.emit('hello', { ok: true, user: pub(user), rooms: Object.values(db.rooms).map(roomPub) });

  const needAuth = cb => { if (!user) { socket.emit('error_msg', { message: 'سجل دخول أولاً' }); if (cb) cb({ error: 'auth' }); return true; } if (user.banned) { socket.emit('error_msg', { message: 'الحساب محظور' }); return true; } return false; };
  const leaveRoom = () => {
    if (!roomCode || !db.rooms[roomCode]) return;
    const r = db.rooms[roomCode];
    delete r.members[socket.id];
    if (user) { const s = r.seats.indexOf(user.id); if (s > -1) { r.seats[s] = null; r.mic[s] = false; } }
    io.to(roomCode).emit('room:state', roomPub(r));
    io.emit('rooms:list', Object.values(db.rooms).map(roomPub));
    save(); roomCode = null;
  };

  socket.on('rooms:list', cb => { const list = Object.values(db.rooms).map(roomPub); socket.emit('rooms:list', list); if (cb) cb(list); });
  socket.on('room:create', (b = {}, cb) => {
    if (needAuth(cb)) return;
    const code = crypto.randomBytes(3).toString('hex').toUpperCase();
    db.rooms[code] = { id: code, code, name: clean(b.name, 50) || 'غرفة ' + user.name, hostId: user.id, hostName: user.name,
      category: clean(b.category, 20) || 'جاكارو', members: {}, seats: Array(8).fill(null), mic: Array(8).fill(false), chat: [], createdAt: now() };
    save(); io.emit('rooms:list', Object.values(db.rooms).map(roomPub));
    if (cb) cb({ room: roomPub(db.rooms[code]) });
  });
  const joinRoom = (b = {}, cb) => {
    if (needAuth(cb)) return;
    const code = clean(b.code || b.roomId || 'GOLD01', 20).toUpperCase();
    const r = db.rooms[code];
    if (!r) { socket.emit('error_msg', { message: 'الغرفة غير موجودة' }); if (cb) cb({ error: 'no room' }); return; }
    leaveRoom(); roomCode = code; socket.join(code);
    r.members[socket.id] = { id: user.id, name: user.name, avatar: user.avatar, vip: !!user.vip };
    io.to(code).emit('room:state', roomPub(r));
    io.to(code).emit('room:chat', { system: true, message: 'دخل ' + user.name + ' الغرفة 👋', at: now() });
    io.emit('rooms:list', Object.values(db.rooms).map(roomPub));
    save(); if (cb) cb({ room: roomPub(r), chat: (r.chat || []).slice(-50) });
  };
  socket.on('room:join', joinRoom);
  socket.on('join_room', joinRoom); // legacy
  socket.on('room:leave', leaveRoom);

  const chat = (b = {}) => {
    if (!roomCode || needAuth()) return;
    const message = clean(b.message, MAX_CHAT); if (!message) return;
    const msg = { id: user.id, name: user.name, avatar: user.avatar, message, at: now() };
    const r = db.rooms[roomCode]; r.chat = (r.chat || []).concat(msg).slice(-100); save();
    io.to(roomCode).emit('room:chat', msg); io.to(roomCode).emit('send_chat', msg);
  };
  socket.on('room:chat', chat); socket.on('send_chat', chat);

  const claimSeat = (b = {}) => {
    if (!roomCode || needAuth()) return;
    const i = Number(b.seat != null ? b.seat : b.seatIndex);
    if (!Number.isInteger(i) || i < 0 || i > 7) return socket.emit('error_msg', { message: 'المقعد 0-7' });
    const r = db.rooms[roomCode];
    if (r.seats[i] && r.seats[i] !== user.id) return socket.emit('error_msg', { message: 'المقعد مشغول' });
    const cur = r.seats.indexOf(user.id); if (cur > -1) { r.seats[cur] = null; r.mic[cur] = false; }
    r.seats[i] = user.id; r.mic[i] = true; save();
    io.to(roomCode).emit('room:state', roomPub(r));
  };
  socket.on('seat:claim', claimSeat); socket.on('claim_voice_seat', claimSeat);
  socket.on('seat:release', () => { if (!roomCode || !user) return; const r = db.rooms[roomCode]; const i = r.seats.indexOf(user.id); if (i > -1) { r.seats[i] = null; r.mic[i] = false; save(); io.to(roomCode).emit('room:state', roomPub(r)); } });
  socket.on('seat:mic', (b = {}) => { if (!roomCode || !user) return; const r = db.rooms[roomCode]; const i = r.seats.indexOf(user.id); if (i > -1) { r.mic[i] = !!b.on; save(); io.to(roomCode).emit('room:state', roomPub(r)); } });

  socket.on('gift:send', (b = {}) => {
    if (!roomCode || needAuth()) return;
    io.to(roomCode).emit('gift:send', { from: user.name, fromId: user.id, to: clean(b.to, MAX_NAME), gift: clean(b.gift, 40) || '🎁', at: now() });
  });
  socket.on('dm:send', (b = {}) => {
    if (needAuth()) return;
    const msg = { from: user.id, fromName: user.name, message: clean(b.message, MAX_CHAT), at: now() };
    if (msg.message) io.to('user:' + clean(b.toId, 20)).emit('dm:send', msg);
  });
  socket.on('report:create', (b = {}, cb) => {
    const report = { id: 'R' + now().toString(36).toUpperCase(), by: user ? user.id : 'guest', byName: user ? user.name : '',
      targetId: clean(b.targetId, 20), targetName: clean(b.targetName, MAX_NAME), room: roomCode || clean(b.room, 60),
      reason: clean(b.reason, 60), details: clean(b.details, 500), status: 'جديد', at: now() };
    db.reports.unshift(report); save(); io.to('owner').emit('report:new', report);
    socket.emit('report:ok', report); if (cb) cb({ report });
  });
  socket.on('owner:join', (b = {}) => { if (OWNER_SECRET && b.secret === OWNER_SECRET) { socket.join('owner'); socket.emit('owner:ok', { reports: db.reports.slice(0, 50) }); } });

  // 2v2 matchmaking + state sync (relay with turn order; full rules stay in app engine)
  socket.on('game:queue', (b = {}, cb) => {
    if (needAuth(cb)) return;
    if (!queue.find(q => q.id === user.id)) queue.push({ id: user.id, name: user.name, socketId: socket.id });
    socket.emit('game:queued', { waiting: queue.length });
    if (queue.length >= 4) {
      const players = queue.splice(0, 4);
      const gameId = 'G' + now().toString(36).toUpperCase();
      const game = { id: gameId, players: players.map((p, i) => ({ ...p, team: i % 2, seat: i })), turn: 0, state: null, at: now() };
      games.set(gameId, game);
      players.forEach(p => { const s = io.sockets.sockets.get(p.socketId); if (s) { s.join(gameId); s.data.gameId = gameId; } });
      io.to(gameId).emit('game:start', game);
    }
    if (cb) cb({ waiting: queue.length });
  });
  socket.on('game:move', (b = {}) => {
    const gid = socket.data.gameId || clean(b.gameId, 30); const g = games.get(gid);
    if (!g || !user) return;
    const me = g.players.find(p => p.id === user.id); if (!me) return;
    if (g.players[g.turn % 4].id !== user.id) return socket.emit('error_msg', { message: 'مو دورك' });
    g.state = b.state || g.state; g.turn++;
    io.to(gid).emit('game:state', { gameId: gid, by: user.id, move: b.move || null, state: g.state, turn: g.turn, next: g.players[g.turn % 4].id, at: now() });
  });
  socket.on('play_move', b => socket.emit('error_msg', { message: 'استخدم game:queue ثم game:move' }));

  socket.on('disconnect', () => {
    leaveRoom();
    const qi = queue.findIndex(q => q.socketId === socket.id); if (qi > -1) queue.splice(qi, 1);
  });
});

server.listen(PORT, () => console.log('Jackaroo Gold server on :' + PORT + ' (health: /health)'));
