// Live Chat REST API.
//
// Every endpoint requires a valid JWT and is scoped to the caller's own
// server-side identity. Conversation authorization is delegated to
// utils/chatAccess, and conversation ids are always re-validated before any
// read or write — a guessed id can never expose another org's messages.

const express = require("express");
const rateLimit = require("express-rate-limit");
const pool = require("../config/db");
const requireAuth = require("../middleware/auth");
const chatAccess = require("../utils/chatAccess");
const chatSocket = require("../realtime/chatSocket");

const multer = require("multer");
const path = require("path");

const router = express.Router();

const MAX_MESSAGE_LENGTH = 4000;
const MAX_FILE_BYTES = 25 * 1024 * 1024; // 25 MB per file

// Extension whitelist. SVG / HTML / scripts are deliberately excluded so an
// uploaded file can never execute in a viewer's browser.
const ALLOWED_EXTENSIONS = new Set([
  ".jpg", ".jpeg", ".png", ".gif", ".webp",
  ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
  ".txt", ".csv", ".zip",
  ".bmp", ".heic", ".avif",
  ".mp3", ".wav", ".ogg", ".m4a", ".aac", ".opus",
  ".mp4", ".mov", ".webm", ".m4v", ".3gp",
]);
// Types the browser may render inline (images, audio, video).
const INLINE_IMAGE_EXTENSIONS = new Set([
  ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".avif",
  ".mp3", ".wav", ".ogg", ".m4a", ".aac", ".opus",
  ".mp4", ".mov", ".webm", ".m4v", ".3gp",
]);

const MIME_BY_EXTENSION = {
  ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png",
  ".gif": "image/gif", ".webp": "image/webp", ".pdf": "application/pdf",
  ".doc": "application/msword",
  ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  ".xls": "application/vnd.ms-excel",
  ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  ".ppt": "application/vnd.ms-powerpoint",
  ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
  ".txt": "text/plain", ".csv": "text/csv", ".zip": "application/zip",
  ".bmp": "image/bmp", ".heic": "image/heic", ".avif": "image/avif",
  ".mp3": "audio/mpeg", ".wav": "audio/wav", ".ogg": "audio/ogg", ".m4a": "audio/mp4",
  ".aac": "audio/aac", ".opus": "audio/ogg",
  ".mp4": "video/mp4", ".mov": "video/quicktime", ".webm": "video/webm",
  ".m4v": "video/mp4", ".3gp": "video/3gpp",
};

// multer decodes multipart filenames as latin1; restore UTF-8 and strip
// anything that could act as a path or control character.
function cleanFileName(original) {
  let name = Buffer.from(String(original || "file"), "latin1").toString("utf8");
  name = path.basename(name.replace(/\\/g, "/")).replace(/[\u0000-\u001f\u007f<>:"|?*]/g, "_").trim();
  if (!name) name = "file";
  if (name.length > 150) {
    const ext = path.extname(name);
    name = name.slice(0, 150 - ext.length) + ext;
  }
  return name;
}

// Creates the attachments table on first start, so no manual SQL step is
// needed. Idempotent; the same statement lives in add_chat_attachments.sql.
const attachmentsReady = pool
  .query(
    `CREATE TABLE IF NOT EXISTS chat_attachments (
       id              SERIAL PRIMARY KEY,
       message_id      INTEGER NOT NULL REFERENCES chat_messages(id) ON DELETE CASCADE,
       conversation_id INTEGER NOT NULL,
       file_name       TEXT NOT NULL,
       mime_type       TEXT NOT NULL,
       size_bytes      INTEGER NOT NULL,
       data            BYTEA NOT NULL,
       created_at      TIMESTAMP DEFAULT NOW()
     )`
  )
  .then(() => pool.query("CREATE INDEX IF NOT EXISTS idx_chat_attachments_message ON chat_attachments(message_id)"))
  .then(() => console.log("chat_attachments table ready"))
  .catch((err) => console.error("chat_attachments setup failed:", err.message));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_FILE_BYTES, files: 1 },
  fileFilter: (req, file, cb) => {
    const ext = path.extname(cleanFileName(file.originalname)).toLowerCase();
    if (!ALLOWED_EXTENSIONS.has(ext)) {
      return cb(new Error("UNSUPPORTED_FILE_TYPE"));
    }
    cb(null, true);
  },
});

// Wraps multer so its errors become clean JSON responses.
function handleUpload(req, res, next) {
  upload.single("file")(req, res, (err) => {
    if (!err) return next();
    if (err.code === "LIMIT_FILE_SIZE") {
      return res.status(413).json({ error: "File is too large (max 25 MB)" });
    }
    if (err.message === "UNSUPPORTED_FILE_TYPE") {
      return res.status(400).json({ error: "This file type is not allowed" });
    }
    console.error("chat upload failed:", err.message);
    return res.status(400).json({ error: "Upload failed" });
  });
}

// Only Super Admin, Organization Admin and Department Manager may use chat.
function requireChatAccess(req, res, next) {
  if (!chatAccess.canUseChat(req.user)) {
    return res.status(403).json({ error: "Live Chat is not available for this account" });
  }
  next();
}

// Sending is throttled per authenticated user (not per IP).
const sendLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 40,
  keyGenerator: (req) => String(req.user ? req.user.id : req.ip),
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "You are sending messages too quickly. Please slow down." },
});

function serializeMessage(row) {
  return {
    id: row.id,
    conversation_id: row.conversation_id,
    sender_id: row.sender_id,
    sender_name: row.sender_name || "Unknown",
    sender_role: row.sender_is_super_admin ? chatAccess.ROLES.SUPER_ADMIN : (row.sender_role || null),
    body: row.body,
    created_at: row.created_at,
    edited_at: row.edited_at,
    attachment: row.attachment_id
      ? {
        id: row.attachment_id,
        file_name: row.attachment_name,
        mime_type: row.attachment_mime,
        size_bytes: row.attachment_size,
      }
      : null,
  };
}

// Loads a conversation and enforces read access; responds 404 (not 403) on
// failure so an unauthorized caller cannot even confirm the id exists.
async function loadAuthorizedConversation(req, res) {
  const conversation = await chatAccess.getConversationById(req.params.id);
  if (!conversation || !chatAccess.canAccessConversation(req.user, conversation)) {
    res.status(404).json({ error: "Conversation not found" });
    return null;
  }
  return conversation;
}

// ---- GET /api/chat/conversations -------------------------------------------
router.get("/conversations", requireAuth, requireChatAccess, async (req, res) => {
  try {
    const conversations = await chatAccess.listConversationsForUser(req.user);
    res.json({ conversations });
  } catch (err) {
    console.error("chat conversations failed:", err.message);
    res.status(500).json({ error: "Server error" });
  }
});

// ---- GET /api/chat/conversations/:id/avatars --------------------------------
// Profile pictures of everyone in the conversation, as { userId: dataUrl|null }.
// Kept separate from the messages payload so a ~60 KB picture is sent once per
// person, not once per message.
router.get("/conversations/:id/avatars", requireAuth, requireChatAccess, async (req, res) => {
  try {
    const conversation = await loadAuthorizedConversation(req, res);
    if (!conversation) return;
    const ids = await chatAccess.getConversationRecipientIds(conversation);
    const avatars = {};
    ids.forEach((id) => { avatars[id] = null; });
    if (ids.length > 0) {
      const result = await pool.query(
        "SELECT id, avatar_url FROM users WHERE id = ANY($1::int[])",
        [ids]
      );
      result.rows.forEach((row) => { avatars[row.id] = row.avatar_url || null; });
    }
    res.json({ avatars });
  } catch (err) {
    console.error("chat avatars failed:", err.message);
    res.status(500).json({ error: "Server error" });
  }
});

// ---- GET /api/chat/unread-count --------------------------------------------
router.get("/unread-count", requireAuth, requireChatAccess, async (req, res) => {
  try {
    const conversations = await chatAccess.listConversationsForUser(req.user);
    const total = conversations.reduce((sum, c) => sum + (c.unread_count || 0), 0);
    res.json({
      unread_count: total,
      per_conversation: conversations.map((c) => ({ id: c.id, unread_count: c.unread_count })),
    });
  } catch (err) {
    console.error("chat unread-count failed:", err.message);
    res.status(500).json({ error: "Server error" });
  }
});

// ---- GET /api/chat/conversations/:id/messages ------------------------------
// Cursor pagination: ?before_id=<id> returns the page of messages older than id.
router.get("/conversations/:id/messages", requireAuth, requireChatAccess, async (req, res) => {
  try {
    const conversation = await loadAuthorizedConversation(req, res);
    if (!conversation) return;
    await attachmentsReady;

    const limit = Math.min(Math.max(Number.parseInt(req.query.limit, 10) || 30, 1), 100);
    const beforeId = Number.parseInt(req.query.before_id, 10);
    const hasCursor = Number.isInteger(beforeId);

    const result = await pool.query(
      `SELECT m.id, m.conversation_id, m.sender_id, m.message_type, m.body,
              m.created_at, m.edited_at,
              u.name AS sender_name, COALESCE(u.is_super_admin, FALSE) AS sender_is_super_admin,
              u.role AS sender_role,
              a.id AS attachment_id, a.file_name AS attachment_name,
              a.mime_type AS attachment_mime, a.size_bytes AS attachment_size
         FROM chat_messages m
         JOIN users u ON u.id = m.sender_id
         LEFT JOIN chat_attachments a ON a.message_id = m.id
        WHERE m.conversation_id = $1
          AND m.deleted_at IS NULL
          AND ($2::int IS NULL OR m.id < $2)
        ORDER BY m.id DESC
        LIMIT $3`,
      [conversation.id, hasCursor ? beforeId : null, limit]
    );

    // Newest-first from SQL, reversed to chronological for rendering.
    const messages = result.rows.reverse().map(serializeMessage);
    const oldestId = messages.length > 0 ? messages[0].id : null;

    // Read receipt: the most recent moment any OTHER participant read this
    // conversation. The client shows "Seen" on own messages up to this time.
    const readRes = await pool.query(
      `SELECT MAX(last_read_at) AS last_read_at
         FROM chat_participants
        WHERE conversation_id = $1 AND user_id <> $2`,
      [conversation.id, req.user.id]
    );

    res.json({
      messages,
      has_more: result.rows.length === limit,
      oldest_id: oldestId,
      others_last_read_at: readRes.rows[0] ? readRes.rows[0].last_read_at : null,
    });
  } catch (err) {
    console.error("chat messages failed:", err.message);
    res.status(500).json({ error: "Server error" });
  }
});

// ---- POST /api/chat/conversations/:id/messages -----------------------------
router.post("/conversations/:id/messages", requireAuth, requireChatAccess, sendLimiter, async (req, res) => {
  try {
    const conversation = await loadAuthorizedConversation(req, res);
    if (!conversation) return;

    const raw = typeof req.body.body === "string" ? req.body.body : "";
    const body = raw.trim();
    if (!body) return res.status(400).json({ error: "Message cannot be empty" });
    if (body.length > MAX_MESSAGE_LENGTH) {
      return res.status(400).json({ error: `Message is too long (max ${MAX_MESSAGE_LENGTH} characters)` });
    }

    const roleName = chatAccess.getRoleName(req.user);

    const inserted = await pool.query(
      `INSERT INTO chat_messages (conversation_id, sender_id, message_type, body)
       VALUES ($1, $2, 'text', $3)
       RETURNING id, conversation_id, sender_id, message_type, body, created_at, edited_at`,
      [conversation.id, req.user.id, body]
    );

    await pool.query(
      `UPDATE chat_conversations SET last_message_at = NOW(), updated_at = NOW() WHERE id = $1`,
      [conversation.id]
    );

    // The sender implicitly has read their own message.
    await pool.query(
      `INSERT INTO chat_participants (conversation_id, user_id, role_in_chat, last_read_at)
       VALUES ($1, $2, $3, NOW())
       ON CONFLICT (conversation_id, user_id)
       DO UPDATE SET last_read_at = NOW()`,
      [conversation.id, req.user.id, roleName]
    );

    const senderName = await pool.query("SELECT name FROM users WHERE id = $1", [req.user.id]);
    const message = serializeMessage({
      ...inserted.rows[0],
      sender_name: senderName.rows[0] ? senderName.rows[0].name : req.user.email,
      sender_is_super_admin: !!req.user.is_super_admin,
      sender_role: req.user.role,
    });

    // Real-time delivery — a failure here must never fail the request.
    try {
      chatSocket.emitNewMessage(conversation.id, message);
      const recipients = await chatAccess.getConversationRecipientIds(conversation);
      chatSocket.notifyUsers(
        recipients.filter((id) => id !== req.user.id),
        { conversationId: conversation.id, message }
      );
    } catch (emitErr) {
      console.error("chat broadcast failed:", emitErr.message);
    }

    res.status(201).json({ message });
  } catch (err) {
    console.error("chat send failed:", err.message);
    res.status(500).json({ error: "Server error" });
  }
});

// ---- POST /api/chat/conversations/:id/attachments --------------------------
// multipart/form-data: file (required), body (optional caption).
// Creates one chat message that carries the file.
router.post(
  "/conversations/:id/attachments",
  requireAuth, requireChatAccess, sendLimiter, handleUpload,
  async (req, res) => {
    const client = await pool.connect();
    try {
      const conversation = await loadAuthorizedConversation(req, res);
      if (!conversation) return;
      await attachmentsReady;

      const file = req.file;
      if (!file || !file.buffer || file.size === 0) {
        return res.status(400).json({ error: "No file received" });
      }

      const fileName = cleanFileName(file.originalname);
      const ext = path.extname(fileName).toLowerCase();
      // Trust our own extension map, never the client-supplied mime type.
      const mimeType = MIME_BY_EXTENSION[ext] || "application/octet-stream";

      const caption = typeof req.body.body === "string" ? req.body.body.trim() : "";
      if (caption.length > MAX_MESSAGE_LENGTH) {
        return res.status(400).json({ error: `Caption is too long (max ${MAX_MESSAGE_LENGTH} characters)` });
      }
      // The list preview and notifications read `body`, so a caption-less file
      // still gets a readable one-line body.
      const body = caption || `\u{1F4CE} ${fileName}`;
      const roleName = chatAccess.getRoleName(req.user);

      await client.query("BEGIN");
      const inserted = await client.query(
        `INSERT INTO chat_messages (conversation_id, sender_id, message_type, body)
         VALUES ($1, $2, 'text', $3)
         RETURNING id, conversation_id, sender_id, message_type, body, created_at, edited_at`,
        [conversation.id, req.user.id, body]
      );
      const messageRow = inserted.rows[0];
      const att = await client.query(
        `INSERT INTO chat_attachments (message_id, conversation_id, file_name, mime_type, size_bytes, data)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id, file_name, mime_type, size_bytes`,
        [messageRow.id, conversation.id, fileName, mimeType, file.size, file.buffer]
      );
      await client.query(
        `UPDATE chat_conversations SET last_message_at = NOW(), updated_at = NOW() WHERE id = $1`,
        [conversation.id]
      );
      await client.query(
        `INSERT INTO chat_participants (conversation_id, user_id, role_in_chat, last_read_at)
         VALUES ($1, $2, $3, NOW())
         ON CONFLICT (conversation_id, user_id)
         DO UPDATE SET last_read_at = NOW()`,
        [conversation.id, req.user.id, roleName]
      );
      await client.query("COMMIT");

      const senderName = await pool.query("SELECT name FROM users WHERE id = $1", [req.user.id]);
      const message = serializeMessage({
        ...messageRow,
        sender_name: senderName.rows[0] ? senderName.rows[0].name : req.user.email,
        sender_is_super_admin: !!req.user.is_super_admin,
        sender_role: req.user.role,
        attachment_id: att.rows[0].id,
        attachment_name: att.rows[0].file_name,
        attachment_mime: att.rows[0].mime_type,
        attachment_size: att.rows[0].size_bytes,
      });

      try {
        chatSocket.emitNewMessage(conversation.id, message);
        const recipients = await chatAccess.getConversationRecipientIds(conversation);
        chatSocket.notifyUsers(
          recipients.filter((id) => id !== req.user.id),
          { conversationId: conversation.id, message }
        );
      } catch (emitErr) {
        console.error("chat broadcast failed:", emitErr.message);
      }

      res.status(201).json({ message });
    } catch (err) {
      try { await client.query("ROLLBACK"); } catch (_) { /* ignore */ }
      console.error("chat attachment send failed:", err.message);
      if (!res.headersSent) res.status(500).json({ error: "Server error" });
    } finally {
      client.release();
    }
  }
);

// ---- GET /api/chat/attachments/:id -----------------------------------------
// Streams the file. Access is re-checked through the owning conversation, so
// a guessed attachment id never leaks another organization's files.
router.get("/attachments/:id", requireAuth, requireChatAccess, async (req, res) => {
  try {
    const attachmentId = Number.parseInt(req.params.id, 10);
    if (!Number.isInteger(attachmentId)) return res.status(404).json({ error: "File not found" });

    const result = await pool.query(
      `SELECT id, conversation_id, file_name, mime_type, size_bytes, data
         FROM chat_attachments WHERE id = $1`,
      [attachmentId]
    );
    const row = result.rows[0];
    if (!row) return res.status(404).json({ error: "File not found" });

    const conversation = await chatAccess.getConversationById(row.conversation_id);
    if (!conversation || !chatAccess.canAccessConversation(req.user, conversation)) {
      return res.status(404).json({ error: "File not found" });
    }

    const ext = path.extname(row.file_name).toLowerCase();
    const inline = INLINE_IMAGE_EXTENSIONS.has(ext) && req.query.download !== "1";
    const asciiName = row.file_name.replace(/[^\x20-\x7e]/g, "_").replace(/"/g, "");

    res.setHeader("Content-Type", row.mime_type);
    res.setHeader("Content-Length", row.data.length);
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Cache-Control", "private, max-age=3600");
    res.setHeader(
      "Content-Disposition",
      `${inline ? "inline" : "attachment"}; filename="${asciiName}"; filename*=UTF-8''${encodeURIComponent(row.file_name)}`
    );
    res.send(row.data);
  } catch (err) {
    console.error("chat attachment download failed:", err.message);
    res.status(500).json({ error: "Server error" });
  }
});

// ---- POST /api/chat/conversations/:id/read ---------------------------------
router.post("/conversations/:id/read", requireAuth, requireChatAccess, async (req, res) => {
  try {
    const conversation = await loadAuthorizedConversation(req, res);
    if (!conversation) return;

    const roleName = chatAccess.getRoleName(req.user);
    await pool.query(
      `INSERT INTO chat_participants (conversation_id, user_id, role_in_chat, last_read_at)
       VALUES ($1, $2, $3, NOW())
       ON CONFLICT (conversation_id, user_id)
       DO UPDATE SET last_read_at = NOW()`,
      [conversation.id, req.user.id, roleName]
    );

    try {
      chatSocket.emitReadUpdate(conversation.id, { userId: req.user.id, readAt: new Date().toISOString() });
    } catch (emitErr) {
      console.error("chat read broadcast failed:", emitErr.message);
    }

    res.json({ message: "Marked as read", unread_count: 0 });
  } catch (err) {
    console.error("chat read failed:", err.message);
    res.status(500).json({ error: "Server error" });
  }
});

// ---- GET /api/chat/participants/presence -----------------------------------
router.get("/participants/presence", requireAuth, requireChatAccess, async (req, res) => {
  try {
    const conversationId = Number.parseInt(req.query.conversation_id, 10);
    const onlineIds = chatSocket.getOnlineUserIds();

    if (Number.isInteger(conversationId)) {
      const conversation = await chatAccess.getConversationById(conversationId);
      if (!conversation || !chatAccess.canAccessConversation(req.user, conversation)) {
        return res.status(404).json({ error: "Conversation not found" });
      }
      const recipients = await chatAccess.getConversationRecipientIds(conversation);
      const online = recipients.filter((id) => onlineIds.includes(id));
      const lastSeen = typeof chatSocket.getLastSeenMap === "function"
        ? await chatSocket.getLastSeenMap(recipients.filter((id) => !onlineIds.includes(id)))
        : {};
      return res.json({
        conversation_id: conversationId,
        online_user_ids: online,
        participant_ids: recipients,
        last_seen: lastSeen,
      });
    }

    // System-wide: also tell the client whether any Super Admin is online
    // (used for the green dot next to "Super Admin" in an Org Admin's list).
    const sa = await pool.query(
      `SELECT id FROM users WHERE is_super_admin = TRUE AND COALESCE(status, 'active') <> 'suspended'`
    );
    const superIds = sa.rows.map((r) => r.id);
    res.json({
      online_user_ids: onlineIds,
      super_admin_online: superIds.some((id) => onlineIds.includes(id)),
    });
  } catch (err) {
    console.error("chat presence failed:", err.message);
    res.status(500).json({ error: "Server error" });
  }
});

// ---- Super Admin only ------------------------------------------------------

function requireSuperAdmin(req, res, next) {
  if (!req.user.is_super_admin) return res.status(403).json({ error: "Super Admin access required" });
  next();
}

// GET /api/chat/superadmin/organizations — one row per Organization Admin.
router.get("/superadmin/organizations", requireAuth, requireSuperAdmin, async (req, res) => {
  try {
    const admins = await pool.query(
      `SELECT u.id, u.name, u.email, u.avatar_url, u.organization_id, o.name AS organization_name
         FROM users u
         LEFT JOIN roles r ON r.id = u.role_id
         LEFT JOIN organizations o ON o.id = u.organization_id
        WHERE COALESCE(u.is_super_admin, FALSE) = FALSE
          AND COALESCE(u.status, 'active') <> 'suspended'
          AND COALESCE(r.name, u.role) = $1
        ORDER BY o.name NULLS LAST, u.name`,
      [chatAccess.ROLES.ORG_ADMIN]
    );

    const summaries = [];
    for (const admin of admins.rows) {
      const conversation = await chatAccess.ensureSuperAdminPrivateConversation(admin);
      const detail = await pool.query(
        `SELECT m.body, m.created_at, u.name AS sender_name
           FROM chat_messages m
           JOIN users u ON u.id = m.sender_id
          WHERE m.conversation_id = $1 AND m.deleted_at IS NULL
          ORDER BY m.id DESC LIMIT 1`,
        [conversation.id]
      );
      const unread = await pool.query(
        `SELECT COUNT(*)::int AS unread
           FROM chat_messages m
           LEFT JOIN chat_participants p
                  ON p.conversation_id = m.conversation_id AND p.user_id = $1
          WHERE m.conversation_id = $2 AND m.sender_id <> $1 AND m.deleted_at IS NULL
            AND m.created_at > COALESCE(p.last_read_at, TIMESTAMP '1970-01-01')`,
        [req.user.id, conversation.id]
      );
      summaries.push({
        conversation_id: conversation.id,
        org_admin_id: admin.id,
        org_admin_name: admin.name,
        org_admin_email: admin.email,
        org_admin_avatar_url: admin.avatar_url || null,
        organization_id: admin.organization_id,
        organization_name: admin.organization_name,
        last_message_preview: detail.rows[0] ? detail.rows[0].body : null,
        last_message_at: detail.rows[0] ? detail.rows[0].created_at : null,
        last_sender_name: detail.rows[0] ? detail.rows[0].sender_name : null,
        unread_count: unread.rows[0].unread || 0,
      });
    }

    res.json({ conversations: summaries });
  } catch (err) {
    console.error("chat superadmin organizations failed:", err.message);
    res.status(500).json({ error: "Server error" });
  }
});

// POST /api/chat/superadmin/conversations — open/create a private conversation.
router.post("/superadmin/conversations", requireAuth, requireSuperAdmin, async (req, res) => {
  try {
    const orgAdminId = Number.parseInt(req.body.organization_admin_id, 10);
    if (!Number.isInteger(orgAdminId)) {
      return res.status(400).json({ error: "organization_admin_id is required" });
    }

    const target = await pool.query(
      `SELECT u.id, u.name, u.organization_id
         FROM users u
         LEFT JOIN roles r ON r.id = u.role_id
        WHERE u.id = $1
          AND COALESCE(u.is_super_admin, FALSE) = FALSE
          AND COALESCE(r.name, u.role) = $2`,
      [orgAdminId, chatAccess.ROLES.ORG_ADMIN]
    );
    if (!target.rows[0]) return res.status(404).json({ error: "Organization Admin not found" });

    const conversation = await chatAccess.ensureSuperAdminPrivateConversation(target.rows[0]);
    res.status(201).json({
      conversation: {
        id: conversation.id,
        conversation_type: conversation.conversation_type,
        organization_id: conversation.organization_id,
        owner_user_id: conversation.owner_user_id,
        owner_name: target.rows[0].name,
      },
    });
  } catch (err) {
    console.error("chat superadmin open failed:", err.message);
    res.status(500).json({ error: "Server error" });
  }
});

// ---- Organization Admin only: direct chats with Department Managers --------

function requireOrgAdmin(req, res, next) {
  if (chatAccess.getRoleName(req.user) !== chatAccess.ROLES.ORG_ADMIN) {
    return res.status(403).json({ error: "Organization Admin access required" });
  }
  next();
}

// GET /api/chat/direct/managers — Department Managers of the caller's own organization.
router.get("/direct/managers", requireAuth, requireOrgAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT u.id, u.name, u.email,
              (SELECT d.name FROM departments d WHERE d.manager_id = u.id LIMIT 1) AS department_name
         FROM users u
         LEFT JOIN roles r ON r.id = u.role_id
        WHERE u.organization_id = $1
          AND COALESCE(u.is_super_admin, FALSE) = FALSE
          AND COALESCE(u.status, 'active') <> 'suspended'
          AND COALESCE(r.name, u.role) = $2
        ORDER BY u.name`,
      [req.user.organization_id, chatAccess.ROLES.DEPT_MANAGER]
    );
    res.json({ managers: result.rows });
  } catch (err) {
    console.error("chat direct managers failed:", err.message);
    res.status(500).json({ error: "Server error" });
  }
});

// POST /api/chat/direct/conversations — open/create a direct chat with one manager.
router.post("/direct/conversations", requireAuth, requireOrgAdmin, async (req, res) => {
  try {
    const managerId = Number.parseInt(req.body && req.body.manager_id, 10);
    if (!Number.isInteger(managerId)) {
      return res.status(400).json({ error: "manager_id is required" });
    }
    const conversation = await chatAccess.ensureDirectConversation(req.user, managerId);
    if (!conversation) return res.status(404).json({ error: "Department Manager not found in your organization" });
    res.status(201).json({
      conversation: {
        id: conversation.id,
        conversation_type: conversation.conversation_type,
        organization_id: conversation.organization_id,
      },
    });
  } catch (err) {
    console.error("chat direct open failed:", err.message);
    res.status(500).json({ error: "Server error" });
  }
});

module.exports = router;
