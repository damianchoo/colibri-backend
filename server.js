// =========================================================================
// COLIBRÍ DE LA SUERTE — BACKEND AUTORITATIVO MULTIJUGADOR
// Stack: Node.js + Express + Socket.IO + Supabase PostgreSQL
// =========================================================================
require('dotenv').config();
const express = require('express');
const http = require('http');
const crypto = require('crypto');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Server } = require('socket.io');
const { createClient } = require('@supabase/supabase-js');

const PORT = process.env.PORT || 3001;
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || 'https://damianchoo.github.io';
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-in-production';

const supabase = (process.env.SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY)
  ? createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY)
  : null;

const app = express();
app.use(helmet());
app.use(express.json({ limit: '1mb' }));
app.use(cors({ origin: [FRONTEND_ORIGIN, 'http://localhost:5500', 'http://127.0.0.1:5500'], credentials: true }));

const apiLimiter = rateLimit({ windowMs: 60 * 1000, max: 120, message: { error: 'Demasiadas solicitudes.' } });
app.use('/api/', apiLimiter);

const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: [FRONTEND_ORIGIN, 'http://localhost:5500', 'http://127.0.0.1:5500'], credentials: true }
});

// Helper: código de invitación seguro de 6 caracteres
function generateInviteCode() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let code = '';
  for (let i = 0; i < 6; i++) code += chars[crypto.randomInt(0, chars.length)];
  return code;
}

// Helper: limpiar texto de chat contra XSS
function sanitizeText(str, maxLen = 400) {
  return String(str || '').replace(/[<>]/g, '').trim().slice(0, maxLen);
}

// Middleware JWT para rutas REST protegidas
function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Token requerido' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Sesión inválida o expirada' });
  }
}

// Health check para Render
app.get('/api/health', (_req, res) => {
  res.json({ ok: true, database: Boolean(supabase), time: new Date().toISOString() });
});

// Registro de usuario
app.post('/api/auth/register', async (req, res) => {
  if (!supabase) return res.status(503).json({ error: 'Base de datos Supabase no configurada' });
  const email = sanitizeText(req.body.email, 120).toLowerCase();
  const displayName = sanitizeText(req.body.displayName, 60);
  const password = String(req.body.password || '');
  if (!email || !displayName || password.length < 6) {
    return res.status(400).json({ error: 'Datos inválidos (contraseña mín. 6 caracteres).' });
  }
  const passwordHash = await bcrypt.hash(password, 10);
  const { data, error } = await supabase
    .from('profiles')
    .insert({ email, display_name: displayName, password_hash: passwordHash, role: 'player' })
    .select('id, email, display_name, role, is_guest')
    .single();
  if (error) return res.status(409).json({ error: 'No se pudo registrar (correo existente).' });
  const token = jwt.sign({ sub: data.id, name: data.display_name, role: data.role, isGuest: false }, JWT_SECRET, { expiresIn: '7d' });
  res.status(201).json({ token, user: data });
});

// Inicio de sesión
app.post('/api/auth/login', async (req, res) => {
  if (!supabase) return res.status(503).json({ error: 'Base de datos Supabase no configurada' });
  const email = sanitizeText(req.body.email, 120).toLowerCase();
  const password = String(req.body.password || '');
  const { data: user } = await supabase.from('profiles').select('*').eq('email', email).single();
  if (!user || !user.password_hash || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: 'Credenciales inválidas' });
  }
  const token = jwt.sign({ sub: user.id, name: user.display_name, role: user.role, isGuest: false }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: { id: user.id, email: user.email, display_name: user.display_name, role: user.role } });
});

// Acceso como invitado (permisos limitados)
app.post('/api/auth/guest', async (req, res) => {
  if (!supabase) return res.status(503).json({ error: 'Base de datos Supabase no configurada' });
  const displayName = sanitizeText(req.body.displayName || 'Invitado', 40);
  const { data, error } = await supabase
    .from('profiles')
    .insert({ display_name: displayName, role: 'guest', is_guest: true })
    .select('id, display_name, role, is_guest')
    .single();
  if (error) return res.status(500).json({ error: 'Error creando invitado' });
  const token = jwt.sign({ sub: data.id, name: data.display_name, role: 'guest', isGuest: true }, JWT_SECRET, { expiresIn: '24h' });
  res.json({ token, user: data });
});

// Listar salas públicas (Modalidad A: Compartidas)
app.get('/api/rooms/public', async (_req, res) => {
  if (!supabase) return res.status(503).json({ error: 'Supabase no configurado' });
  const { data, error } = await supabase
    .from('rooms')
    .select('id, invite_code, name, room_type, max_players, total_numbers, status, created_at')
    .eq('room_type', 'shared')
    .order('created_at', { ascending: false })
    .limit(50);
  if (error) return res.status(500).json({ error: 'Error consultando salas' });
  res.json(data);
});

// =========================================================================
// SOCKET.IO — COMUNICACIÓN BIDIRECCIONAL Y AUTORIDAD DEL SORTEO
// =========================================================================
const chatRateMap = new Map(); // protección anti-spam por usuario

io.use((socket, next) => {
  const token = socket.handshake.auth?.token;
  if (!token) return next(new Error('No autorizado'));
  try {
    socket.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    next(new Error('Token inválido'));
  }
});

io.on('connection', (socket) => {
  const userId = socket.user.sub;
  const userName = socket.user.name;

  io.emit('user:connected', { userId, name: userName });

  // Crear sala (compartida o independiente)
  socket.on('room:create', async (payload = {}) => {
    try {
      if (!supabase || socket.user.isGuest) {
        return socket.emit('server:error', { message: 'Los invitados no pueden crear salas.' });
      }
      const name = sanitizeText(payload.name || 'Sala Colibrí', 80);
      const roomType = payload.roomType === 'independent' ? 'independent' : 'shared';
      const totalNumbers = Math.min(500, Math.max(10, parseInt(payload.totalNumbers, 10) || 90));
      const maxPlayers = Math.min(1000, Math.max(2, parseInt(payload.maxPlayers, 10) || 100));
      const prizes = Array.isArray(payload.prizes) ? payload.prizes.slice(0, 10) : [{ name: 'Premio Principal' }];
      const inviteCode = generateInviteCode();

      const { data: room, error } = await supabase
        .from('rooms')
        .insert({ name, room_type: roomType, invite_code: inviteCode, creator_id: userId, admin_id: userId, total_numbers: totalNumbers, max_players: maxPlayers, prizes, status: 'waiting' })
        .select('*')
        .single();
      if (error) throw error;

      await supabase.from('room_members').insert({ room_id: room.id, profile_id: userId, member_role: 'admin' });
      const { data: game } = await supabase.from('games').insert({ room_id: room.id, status: 'waiting' }).select('*').single();

      socket.join(room.id);
      socket.emit('room:created', { room, game });
    } catch (err) {
      socket.emit('server:error', { message: 'No se pudo crear la sala.' });
    }
  });

  // Unirse a una sala por código de invitación
  socket.on('room:join', async ({ inviteCode } = {}) => {
    try {
      if (!supabase || !inviteCode) return socket.emit('server:error', { message: 'Código inválido.' });
      const code = String(inviteCode).trim().toUpperCase();
      const { data: room } = await supabase.from('rooms').select('*').eq('invite_code', code).single();
      if (!room) return socket.emit('server:error', { message: 'Sala no encontrada.' });

      await supabase.from('room_members').upsert(
        { room_id: room.id, profile_id: userId, member_role: room.admin_id === userId ? 'admin' : (socket.user.isGuest ? 'guest' : 'player'), is_connected: true },
        { onConflict: 'room_id,profile_id' }
      );

      socket.join(room.id);
      const { data: members } = await supabase.from('room_members').select('profile_id, member_role, is_connected, is_muted').eq('room_id', room.id);
      const { data: game } = await supabase.from('games').select('*').eq('room_id', room.id).order('created_at', { ascending: false }).limit(1).single();
      const { data: drawn } = game ? await supabase.from('drawn_numbers').select('number_value, drawn_order').eq('game_id', game.id).order('drawn_order', { ascending: true }) : { data: [] };

      io.to(room.id).emit('room:players', { roomId: room.id, members: members || [] });
      socket.emit('room:updated', { room, game, drawnNumbers: drawn || [] });
    } catch {
      socket.emit('server:error', { message: 'Error al ingresar a la sala.' });
    }
  });

  // Iniciar / Pausar / Reanudar partida (solo admin de la sala)
  const changeGameStatus = async (roomId, targetStatus, eventName) => {
    const { data: room } = await supabase.from('rooms').select('id, admin_id').eq('id', roomId).single();
    if (!room || room.admin_id !== userId) return socket.emit('server:error', { message: 'Solo el administrador de la sala puede hacer esto.' });
    await supabase.from('rooms').update({ status: targetStatus }).eq('id', roomId);
    const { data: game } = await supabase.from('games').select('*').eq('room_id', roomId).order('created_at', { ascending: false }).limit(1).single();
    if (game) await supabase.from('games').update({ status: targetStatus }).eq('id', game.id);
    io.to(roomId).emit(eventName, { roomId, status: targetStatus, at: new Date().toISOString() });
  };

  socket.on('room:start', ({ roomId } = {}) => changeGameStatus(roomId, 'playing', 'game:started'));
  socket.on('room:pause', ({ roomId } = {}) => changeGameStatus(roomId, 'paused', 'game:paused'));
  socket.on('room:resume', ({ roomId } = {}) => changeGameStatus(roomId, 'playing', 'game:resumed'));

  // Extracción oficial de número en el SERVIDOR (crypto.randomInt, sin repetidos)
  socket.on('room:draw', async ({ roomId } = {}) => {
    try {
      const { data: room } = await supabase.from('rooms').select('*').eq('id', roomId).single();
      if (!room || room.admin_id !== userId) return socket.emit('server:error', { message: 'No autorizado para sortear.' });
      if (room.status !== 'playing') return socket.emit('server:error', { message: 'La partida no está en curso.' });

      const { data: game } = await supabase.from('games').select('*').eq('room_id', roomId).order('created_at', { ascending: false }).limit(1).single();
      const { data: alreadyDrawn } = await supabase.from('drawn_numbers').select('number_value').eq('game_id', game.id);
      const used = new Set((alreadyDrawn || []).map(d => d.number_value));

      const available = [];
      for (let i = 1; i <= room.total_numbers; i++) if (!used.has(i)) available.push(i);
      if (!available.length) {
        await supabase.from('rooms').update({ status: 'finished' }).eq('id', roomId);
        return io.to(roomId).emit('game:finished', { roomId });
      }

      const drawnNumber = available[crypto.randomInt(0, available.length)];
      const drawnOrder = used.size + 1;

      await supabase.from('drawn_numbers').insert({ game_id: game.id, number_value: drawnNumber, drawn_by: userId, drawn_order: drawnOrder });
      await supabase.from('game_history').insert({ room_id: roomId, game_id: game.id, actor_id: userId, event_type: 'number:drawn', payload: { number: drawnNumber, order: drawnOrder } });

      io.to(roomId).emit('number:drawn', { roomId, number: drawnNumber, order: drawnOrder, remaining: available.length - 1 });
    } catch {
      socket.emit('server:error', { message: 'Error al extraer número.' });
    }
  });

  // Chat aislado por sala con protección anti-spam
  socket.on('chat:send', async ({ roomId, message } = {}) => {
    const now = Date.now();
    const last = chatRateMap.get(userId) || 0;
    if (now - last < 700) return socket.emit('server:error', { message: 'Enviás mensajes demasiado rápido.' });
    chatRateMap.set(userId, now);

    const clean = sanitizeText(message, 400);
    if (!clean || !roomId) return;

    const { data: member } = await supabase.from('room_members').select('member_role, is_muted').eq('room_id', roomId).eq('profile_id', userId).single();
    if (!member) return socket.emit('server:error', { message: 'No pertenecés a esta sala.' });
    if (member.is_muted) return socket.emit('server:error', { message: 'Fuiste silenciado en esta sala.' });

    const payload = {
      room_id: roomId,
      profile_id: userId,
      sender_name: userName,
      message: clean,
      is_admin_message: member.member_role === 'admin'
    };
    await supabase.from('chat_messages').insert(payload);
    io.to(roomId).emit('chat:message', { ...payload, created_at: new Date().toISOString() });
  });

  socket.on('disconnect', () => {
    io.emit('user:disconnected', { userId });
  });
});

server.listen(PORT, () => {
  console.log(`Colibrí Backend activo en puerto ${PORT} (CORS: ${FRONTEND_ORIGIN})`);
});
