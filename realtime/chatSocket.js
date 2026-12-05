// Socket.IO gateway for Live Chat.
//
// Authenticates every socket with the same JWT the REST API uses, then
// authorizes each room join through utils/chatAccess — a client can only
// ever subscribe to conversations it is genuinely allowed to read.
//
// Presence is tracked in-memory (userId -> set of live socket ids) which is
// correct for the single-instance Render deployment. If the backend is ever
// scaled horizontally this map must move to a shared adapter (e.g. Redis).

const { Server } = require("socket.io");
const jwt = require("jsonwebtoken");
const pool = require("../config/db");
const chatAccess = require("../utils/chatAccess");

let io = null;
const onlineSockets = new Map(); // userId(string) -> Set<socketId>

function roomOf(conversationId) {
  return `conversation:${conversationId}`;
}

function userRoomOf(userId) {
  return `user:${userId}`;
}

// ---- Presence registry ------------------------------------------------------

function markOnline(userId, socketId) {
  const key = String(userId);
  if (!onlineSockets.has(key)) onlineSockets.set(key, new Set());
  onlineSockets.get(key).add(socketId);
}

function markOffline(userId, socketId) {
  const key = String(userId);
  const set = onlineSockets.get(key);
  if (!set) return;
  set.delete(socketId);
  if (set.size === 0) onlineSockets.delete(key);
}

function isOnline(userId) {
  return onlineSockets.has(String(userId));
}

// Persist "last seen" (best-effort: a missing column must never break chat).
async function touchLastSeen(userId) {
  try {
    const r = await pool.query("UPDATE users SET last_seen_at = NOW() WHERE id = $1 RETURNING last_seen_at", [userId]);
    return r.rows[0] ? r.rows[0].last_seen_at : new Date();
  } catch (err) {
    return new Date();
  }
}

// { [userId]: ISO string | null } for the given users.
async function getLastSeenMap(userIds) {
  const map = {};
  if (!userIds || userIds.length === 0) return map;
  try {
    const r = await pool.query("SELECT id, last_seen_at FROM users WHERE id = ANY($1::int[])", [userIds]);
    r.rows.forEach((row) => { map[row.id] = row.last_seen_at ? new Date(row.last_seen_at).toISOString() : null; });
  } catch (err) {
    // column not migrated yet — presence still works, just without last seen
  }
  return map;
}

function getOnlineUserIds() {
  return [...onlineSockets.keys()].map((id) => Number.parseInt(id, 10)).filter(Number.isInteger);
}

// ---- Public emitters used by the REST routes ---------------------------------

// A new message for everyone currently viewing the conversation.
function emitNewMessage(conversationId, message) {
  if (!io) return;
  io.to(roomOf(conversationId)).emit("chat:message", message);
}

// A lightweight ping to specific users (badge + sound), even if they are
// not currently viewing that conversation.
function notifyUsers(userIds, payload) {
  if (!io) return;
  userIds.forEach((userId) => {
    io.to(userRoomOf(userId)).emit("chat:notify", payload);
  });
}

// Read receipts changed (someone read the conversation) — refresh the ticks.
function emitReadUpdate(conversationId, payload) {
  if (!io) return;
  io.to(roomOf(conversationId)).emit("chat:read", { conversationId, ...payload });
}

// ---- Initialization ----------------------------------------------------------

function initChatSocket(httpServer) {
  io = new Server(httpServer, {
    path: "/socket.io",
    cors: { origin: true, credentials: true },
  });

  // Handshake auth — runs once per connection attempt.
  io.use(async (socket, next) => {
    try {
      const token = socket.handshake.auth && socket.handshake.auth.token;
      if (!token) return next(new Error("unauthorized"));

      let decoded;
      try {
        decoded = jwt.verify(token, process.env.JWT_SECRET);
      } catch (err) {
        return next(new Error("unauthorized"));
      }

      // Employees / agents and any unknown role are refused outright.
      if (!chatAccess.canUseChat(decoded)) return next(new Error("forbidden"));

      // A disabled/deleted organization cuts off its chat immediately.
      if (!decoded.is_super_admin && decoded.organization_id) {
        const org = await pool.query("SELECT status FROM organizations WHERE id = $1", [decoded.organization_id]);
        if (!org.rows[0] || org.rows[0].status === "inactive") return next(new Error("forbidden"));
      }
      // A Department Manager loses chat access when their department is disabled.
      if (decoded.role === chatAccess.ROLES.DEPT_MANAGER) {
        const dept = await pool.query("SELECT status FROM departments WHERE manager_id = $1", [decoded.id]);
        if (dept.rows[0] && dept.rows[0].status !== "active") return next(new Error("forbidden"));
      }

      socket.data.user = decoded;
      return next();
    } catch (err) {
      return next(new Error("unauthorized"));
    }
  });

  io.on("connection", (socket) => {
    const user = socket.data.user;
    markOnline(user.id, socket.id);
    socket.join(userRoomOf(user.id));
    io.emit("chat:presence", { userId: user.id, online: true, isSuperAdmin: !!user.is_super_admin });

    // Join a conversation room only after a fresh authorization check.
    socket.on("conversation:join", async (payload, ack) => {
      try {
        const conversationId = Number.parseInt(payload && payload.conversationId, 10);
        const conversation = await chatAccess.getConversationById(conversationId);
        if (!conversation || !chatAccess.canAccessConversation(user, conversation)) {
          if (typeof ack === "function") ack({ ok: false, error: "forbidden" });
          return;
        }
        socket.join(roomOf(conversationId));
        if (typeof ack === "function") ack({ ok: true });
      } catch (err) {
        if (typeof ack === "function") ack({ ok: false, error: "error" });
      }
    });

    socket.on("conversation:leave", (payload) => {
      const conversationId = Number.parseInt(payload && payload.conversationId, 10);
      if (Number.isInteger(conversationId)) socket.leave(roomOf(conversationId));
    });

    // Typing is never persisted — it is only relayed to authorized peers.
    socket.on("typing", async (payload) => {
      try {
        const conversationId = Number.parseInt(payload && payload.conversationId, 10);
        if (!Number.isInteger(conversationId)) return;
        const conversation = await chatAccess.getConversationById(conversationId);
        if (!conversation || !chatAccess.canAccessConversation(user, conversation)) return;
        socket.to(roomOf(conversationId)).emit("typing", {
          conversationId,
          userId: user.id,
          name: user.name || user.email,
          isTyping: !!(payload && payload.isTyping),
        });
      } catch (err) {
        // ignore — typing is best-effort
      }
    });

    socket.on("disconnect", async () => {
      markOffline(user.id, socket.id);
      if (isOnline(user.id)) return; // still connected from another tab/device
      const lastSeenAt = await touchLastSeen(user.id);
      // Re-check: the user may have reconnected while we wrote to the DB.
      if (isOnline(user.id)) return;
      io.emit("chat:presence", {
        userId: user.id,
        online: false,
        isSuperAdmin: !!user.is_super_admin,
        lastSeenAt: new Date(lastSeenAt).toISOString(),
      });
    });
  });

  return io;
}

module.exports = {
  initChatSocket,
  emitNewMessage,
  notifyUsers,
  emitReadUpdate,
  getOnlineUserIds,
  getLastSeenMap,
  isOnline,
};
