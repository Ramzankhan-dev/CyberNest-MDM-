// CyberNest AI Support Assistant — REST API.
//
// Role-aware, grounded support chatbot backend. It identifies the caller
// from their verified token (dashboard user OR Android-Agent employee),
// retrieves ONLY the knowledge that role is allowed to see, and — when an
// AI provider is configured — asks it to answer strictly from that
// retrieved context. If no provider is configured (or it fails), it falls
// back to the verified FAQ knowledge base and says so honestly.
//
// Security summary:
//   * never trusts user_id / organization_id / role from the client;
//   * conversation rows are always re-checked against the caller's identity;
//   * only retrieved snippets (never tables/rows) are sent to the provider;
//   * API keys live only in backend env vars and are never logged/returned.

const express = require("express");
const rateLimit = require("express-rate-limit");
const pool = require("../config/db");
const requireAuth = require("../middleware/auth");
const requireSuperAdmin = require("../middleware/superAdmin");
const requireAnyAuth = require("../middleware/anyAuth");
const aiProvider = require("../utils/aiProvider");
const logAudit = require("../utils/auditLog");
const { notifySupportTicket } = require("../utils/adminNotifications");
const {
  FAQ_SEED,
  RETIRED_FAQ_QUESTIONS,
  SUGGESTED_PROMPTS,
  retrieveKnowledge,
  buildSystemPrompt,
} = require("../utils/aiKnowledgeBase");

const router = express.Router();

const VALID_ROLES = ["SuperAdmin", "OrganizationAdmin", "DepartmentManager", "Employee"];
const MAX_QUESTION_LENGTH = 1000;
const MAX_HISTORY_MESSAGES = 100;

// Cost control: 12 questions per minute per client IP. Combined with the
// per-answer cache below, this keeps a misbehaving client from hammering a
// paid AI provider.
const chatRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 12,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "You're sending questions too quickly. Please wait a moment and try again." },
});

// Small in-memory cache for answered questions (per role) so repeats don't
// cost a provider call. Bounded and TTL'd; never persisted.
const ANSWER_CACHE_TTL_MS = 10 * 60 * 1000;
const ANSWER_CACHE_MAX = 200;
const answerCache = new Map();

function cacheKey(role, question) {
  return `${role}::${String(question).toLowerCase().replace(/\s+/g, " ").trim()}`;
}

function cacheGet(role, question) {
  const entry = answerCache.get(cacheKey(role, question));
  if (!entry) return null;
  if (Date.now() - entry.at > ANSWER_CACHE_TTL_MS) {
    answerCache.delete(cacheKey(role, question));
    return null;
  }
  return entry;
}

function cacheSet(role, question, value) {
  const key = cacheKey(role, question);
  if (answerCache.size >= ANSWER_CACHE_MAX) {
    // Drop the oldest entry.
    const oldest = answerCache.keys().next().value;
    if (oldest !== undefined) answerCache.delete(oldest);
  }
  answerCache.set(key, { ...value, at: Date.now() });
}

// ---- Knowledge base access -------------------------------------------------

// Keeps the default FAQ rows in `faq_entries` in step with FAQ_SEED, once per
// server start: default rows are inserted or updated to the current text, and
// default questions that were replaced (RETIRED_FAQ_QUESTIONS) are switched
// off. FAQ rows with other questions are left untouched. Best-effort: if the
// table is missing, the in-code defaults still serve the assistant.
let faqSeedDone = null;
function ensureFaqSeed() {
  if (!faqSeedDone) {
    faqSeedDone = (async () => {
      try {
        for (const f of FAQ_SEED) {
          await pool.query(
            `INSERT INTO faq_entries (question, answer, category, keywords, allowed_roles, is_active)
             VALUES ($1, $2, $3, $4, $5::text[], TRUE)
             ON CONFLICT (question) DO UPDATE SET
               answer = EXCLUDED.answer, category = EXCLUDED.category, keywords = EXCLUDED.keywords,
               allowed_roles = EXCLUDED.allowed_roles, is_active = TRUE, updated_at = NOW()`,
            [f.question, f.answer, f.category, f.keywords || "", f.allowed_roles]
          );
        }
        await pool.query(
          "UPDATE faq_entries SET is_active = FALSE, updated_at = NOW() WHERE question = ANY($1::text[]) AND is_active = TRUE",
          [RETIRED_FAQ_QUESTIONS]
        );
        console.log(`[ai-support] FAQ knowledge base synced (${FAQ_SEED.length} entries).`);
      } catch (err) {
        faqSeedDone = null; // try again on the next request
        console.warn("[ai-support] FAQ seed skipped:", err.message);
      }
    })();
  }
  return faqSeedDone;
}

// Load active FAQ entries. Falls back to the in-code defaults if the DB is
// unavailable, so the API never hard-fails on a missing migration.
async function loadFaqEntries() {
  try {
    const result = await pool.query(
      "SELECT id, question, answer, category, keywords, allowed_roles, is_active FROM faq_entries WHERE is_active = TRUE ORDER BY category, id"
    );
    if (result.rows.length > 0) {
      return result.rows.map((r) => ({ ...r, allowed_roles: r.allowed_roles || ["all"] }));
    }
  } catch (err) {
    console.warn("[ai-support] Falling back to in-code knowledge base:", err.message);
  }
  return FAQ_SEED.map((f) => ({ ...f, id: null, is_active: true }));
}

// Compose an answer straight from retrieved FAQ entries (no AI provider).
function buildFaqAnswer(matches) {
  if (!matches.length) return null;
  const top = matches[0];
  let text = top.answer;
  if (matches.length > 1) {
    text += "\n\nYou can also ask about:\n" + matches.slice(1).map((m) => `• ${m.question}`).join("\n");
  }
  return text;
}

// ---- Ownership helpers -----------------------------------------------------

// A conversation is owned by the exact (kind, userId) pair — dashboard users
// and employees have separate id spaces, so both parts must match.
async function findOwnedConversation(conversationId, identity) {
  if (!conversationId) return null;
  const result = await pool.query(
    `SELECT * FROM ai_support_conversations
      WHERE id = $1 AND user_id = $2 AND user_kind = $3`,
    [conversationId, identity.userId, identity.kind]
  );
  return result.rows[0] || null;
}

async function createConversation(identity, title) {
  const result = await pool.query(
    `INSERT INTO ai_support_conversations (user_id, user_kind, organization_id, title)
     VALUES ($1, $2, $3, $4) RETURNING id, created_at, updated_at`,
    [identity.userId, identity.kind, identity.organizationId, title ? String(title).slice(0, 120) : null]
  );
  return result.rows[0];
}

async function hasAiSupportSchema() {
  const result = await pool.query(
    `SELECT
       to_regclass('public.ai_support_conversations') IS NOT NULL AS conversations,
       to_regclass('public.ai_support_messages') IS NOT NULL AS messages,
       to_regclass('public.faq_entries') IS NOT NULL AS faqs`
  );
  const tables = result.rows[0];
  return tables.conversations && tables.messages && tables.faqs;
}

// ===========================================================================
//  Knowledge / metadata
// ===========================================================================

// GET /api/ai-support/faqs — FAQ entries available to the caller's role,
// plus role-specific suggested prompts and provider availability.
router.get("/faqs", requireAnyAuth, async (req, res) => {
  try {
    const identity = req.aiIdentity;
    if (!VALID_ROLES.includes(identity.role)) {
      return res.status(403).json({ error: "Your account role cannot use the assistant" });
    }

    await ensureFaqSeed();
    const entries = await loadFaqEntries();
    const visible = entries.filter(
      (e) => (e.allowed_roles || ["all"]).includes(identity.role) || (e.allowed_roles || []).includes("all")
    );

    res.json({
      role: identity.role,
      faqs: visible.map((e) => ({ id: e.id, question: e.question, category: e.category })),
      suggested_prompts: SUGGESTED_PROMPTS[identity.role] || [],
      ai_available: aiProvider.isConfigured(),
      provider: aiProvider.isConfigured() ? aiProvider.providerLabel() : null,
      model: aiProvider.isConfigured() ? aiProvider.modelLabel() : null,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// ===========================================================================
//  Chat
// ===========================================================================

// POST /api/ai-support/chat  { question, conversation_id? }
router.post("/chat", requireAnyAuth, chatRateLimiter, async (req, res) => {
  try {
    const identity = req.aiIdentity;
    if (!VALID_ROLES.includes(identity.role)) {
      return res.status(403).json({ error: "Your account role cannot use the assistant" });
    }

    const question = String(req.body?.question || "").trim();
    if (question.length < 2) {
      return res.status(400).json({ error: "Please enter a question" });
    }
    if (question.length > MAX_QUESTION_LENGTH) {
      return res.status(400).json({ error: `Your question is too long (max ${MAX_QUESTION_LENGTH} characters)` });
    }

    // The FAQ assistant can answer without persistence tables. This avoids
    // turning a missing optional migration into a generic chat 500.
    const persistenceAvailable = await hasAiSupportSchema();

    // Resolve (or create) the conversation this message belongs to.
    let conversation = null;
    const requestedId = req.body?.conversation_id ? parseInt(req.body.conversation_id, 10) : null;
    if (persistenceAvailable && requestedId) {
      conversation = await findOwnedConversation(requestedId, identity);
      if (!conversation) return res.status(404).json({ error: "Conversation not found" });
    } else if (persistenceAvailable) {
      conversation = await createConversation(identity, question.slice(0, 80));
    }

    await ensureFaqSeed();
    const entries = await loadFaqEntries();
    const matches = retrieveKnowledge(entries, question, identity.role, 4);

    let answerText = null;
    let source = "faq";
    let notice = null;

    const cached = cacheGet(identity.role, question);
    if (cached) {
      answerText = cached.text;
      source = cached.source;
      notice = cached.notice || null;
    } else if (aiProvider.isConfigured()) {
      const ai = await aiProvider.generateAnswer({
        system: buildSystemPrompt(identity.role),
        user: question,
        context: matches,
      });
      if (ai.ok) {
        answerText = ai.text;
        source = "ai";
        cacheSet(identity.role, question, { text: answerText, source });
      } else {
        // Provider failed — fall back to the verified knowledge base and be
        // honest about it. Never leak the provider error details.
        answerText = buildFaqAnswer(matches);
        source = answerText ? "faq" : "fallback";
        notice =
          ai.errorType === "quota"
            ? "The AI service has reached its usage limit right now, so here is the verified answer from the CyberNest knowledge base."
            : ai.errorType === "auth"
              ? "The AI provider rejected its backend credentials. An administrator should check the AI provider configuration. Here is the verified answer from the CyberNest knowledge base."
              : ai.errorType === "badrequest"
                ? "The AI provider rejected the request. An administrator should check the AI model and base URL settings. Here is the verified answer from the CyberNest knowledge base."
                : "The AI service is temporarily unavailable, so here is the verified answer from the CyberNest knowledge base.";
      }
    } else {
      answerText = buildFaqAnswer(matches);
      source = answerText ? "faq" : "fallback";
      notice = "AI provider is not configured, so answers come from the verified CyberNest FAQ knowledge base.";
    }

    if (!answerText) {
      answerText =
        "I couldn't find a verified answer to that in the CyberNest knowledge base, so I won't guess. " +
        "If you'd like, use the \u201cSubmit a support ticket\u201d option below and a CyberNest administrator will help you directly.";
      source = "fallback";
    }

    let userMessage = null;
    let assistantMessage = null;
    if (conversation) {
      // Persist the turn (user + assistant) when the migration is installed.
      const userMsg = await pool.query(
        `INSERT INTO ai_support_messages (conversation_id, sender_type, message_text, source)
         VALUES ($1, 'user', $2, NULL) RETURNING id, created_at`,
        [conversation.id, question]
      );
      const assistantMsg = await pool.query(
        `INSERT INTO ai_support_messages (conversation_id, sender_type, message_text, source)
         VALUES ($1, 'assistant', $2, $3) RETURNING id, created_at`,
        [conversation.id, answerText, source]
      );
      await pool.query("UPDATE ai_support_conversations SET updated_at = NOW() WHERE id = $1", [conversation.id]);
      userMessage = userMsg.rows[0];
      assistantMessage = assistantMsg.rows[0];
    } else {
      const migrationNotice =
        "Chat history is not being saved yet. Run add_ai_support_schema.sql to enable saved conversations.";
      notice = notice ? `${notice} ${migrationNotice}` : migrationNotice;
    }

    res.json({
      conversation_id: conversation?.id || null,
      source,
      ai_available: aiProvider.isConfigured(),
      notice,
      matches: matches.map((m) => m.question),
      suggestions: SUGGESTED_PROMPTS[identity.role] || [],
      user_message: userMessage ? {
        id: userMessage.id,
        sender_type: "user",
        message_text: question,
        created_at: userMessage.created_at,
      } : null,
      message: {
        id: assistantMessage?.id || null,
        sender_type: "assistant",
        message_text: answerText,
        source,
        created_at: assistantMessage?.created_at || new Date().toISOString(),
      },
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// ===========================================================================
//  Conversation history / persistence
// ===========================================================================

// GET /api/ai-support/conversations — the caller's own conversations.
router.get("/conversations", requireAnyAuth, async (req, res) => {
  try {
    if (!(await hasAiSupportSchema())) return res.json({ conversations: [], persistence_available: false });
    const identity = req.aiIdentity;
    const result = await pool.query(
      `SELECT id, title, created_at, updated_at
         FROM ai_support_conversations
        WHERE user_id = $1 AND user_kind = $2
        ORDER BY updated_at DESC
        LIMIT 30`,
      [identity.userId, identity.kind]
    );
    res.json({ conversations: result.rows, persistence_available: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// POST /api/ai-support/conversations — start a fresh conversation.
router.post("/conversations", requireAnyAuth, async (req, res) => {
  try {
    const conversation = await createConversation(req.aiIdentity, req.body?.title || "New conversation");
    res.status(201).json({ conversation });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/ai-support/history?conversation_id=<id> — messages for one owned
// conversation. Without an id, returns the most recent conversation.
router.get("/history", requireAnyAuth, async (req, res) => {
  try {
    if (!(await hasAiSupportSchema())) {
      return res.json({ conversation_id: null, messages: [], persistence_available: false });
    }
    const identity = req.aiIdentity;
    let conversationId = req.query.conversation_id ? parseInt(req.query.conversation_id, 10) : null;

    if (conversationId) {
      const owned = await findOwnedConversation(conversationId, identity);
      if (!owned) return res.status(404).json({ error: "Conversation not found" });
    } else {
      const latest = await pool.query(
        `SELECT id FROM ai_support_conversations
          WHERE user_id = $1 AND user_kind = $2
          ORDER BY updated_at DESC LIMIT 1`,
        [identity.userId, identity.kind]
      );
      conversationId = latest.rows[0]?.id || null;
    }

    if (!conversationId) {
      return res.json({ conversation_id: null, messages: [] });
    }

    const messages = await pool.query(
      `SELECT id, sender_type, message_text, source, created_at
         FROM ai_support_messages
        WHERE conversation_id = $1
        ORDER BY id ASC
        LIMIT $2`,
      [conversationId, MAX_HISTORY_MESSAGES]
    );

    res.json({ conversation_id: conversationId, messages: messages.rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// DELETE /api/ai-support/conversations/:id — delete the caller's own
// conversation (and its messages via ON DELETE CASCADE).
router.delete("/conversations/:id", requireAnyAuth, async (req, res) => {
  try {
    const identity = req.aiIdentity;
    const id = parseInt(req.params.id, 10);
    if (!id) return res.status(400).json({ error: "Invalid conversation id" });

    const result = await pool.query(
      "DELETE FROM ai_support_conversations WHERE id = $1 AND user_id = $2 AND user_kind = $3",
      [id, identity.userId, identity.kind]
    );
    if (result.rowCount === 0) return res.status(404).json({ error: "Conversation not found" });
    res.json({ message: "Conversation deleted" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// ===========================================================================
//  Human support fallback — reuses the EXISTING support_requests workflow
// ===========================================================================

// POST /api/ai-support/tickets  { description, context? }
// Creates a row in the existing `support_requests` table (the same table the
// Android Agent writes to) so there is no duplicate ticket system. The
// frontend only calls this AFTER the user confirms.
router.post("/tickets", requireAnyAuth, async (req, res) => {
  try {
    const identity = req.aiIdentity;
    const description = String(req.body?.description || "").trim();
    if (description.length < 5) return res.status(400).json({ error: "Please describe your issue" });
    if (description.length > 2000) return res.status(400).json({ error: "Description is too long (max 2000 characters)" });

    const context = req.body?.context ? String(req.body.context).slice(0, 500) : "";
    const fullDescription = `[AI Assistant] ${description}${context ? `\n\n--- Context ---\n${context}` : ""}`;

    const insert = await pool.query(
      `INSERT INTO support_requests (organization_id, device_id, ticket_number, description)
       VALUES ($1, NULL, 'PENDING', $2) RETURNING id`,
      [identity.organizationId, fullDescription]
    );
    const ticketId = insert.rows[0].id;
    const ticketNumber = `CN-${String(ticketId).padStart(6, "0")}`;
    await pool.query("UPDATE support_requests SET ticket_number = $1 WHERE id = $2", [ticketNumber, ticketId]);

    await logAudit({
      userId: identity.kind === "user" ? identity.userId : null,
      organizationId: identity.organizationId,
      action: "support_ticket_created",
      status: "success",
      req,
      details: `${ticketNumber} (AI assistant, ${identity.role}): ${description.slice(0, 100)}`,
    });

    // Employees have no dashboard; notify their Organization Admin so the
    // ticket is actioned. (Admin-created tickets are already visible to the
    // admin who raised them.)
    if (identity.kind === "employee" && identity.organizationId) {
      await notifySupportTicket({
        organizationId: identity.organizationId,
        ticketId,
        ticketNumber,
        deviceId: null,
        deviceName: null,
        employeeName: identity.displayName,
        description,
      });
    }

    res.status(201).json({ ticket_number: ticketNumber, message: "Support ticket submitted" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// ===========================================================================
//  Super Admin knowledge-base management
// ===========================================================================

// GET /api/ai-support/admin/faqs — every entry, including inactive ones.
router.get("/admin/faqs", requireAuth, requireSuperAdmin, async (req, res) => {
  try {
    await ensureFaqSeed();
    const result = await pool.query(
      "SELECT id, question, answer, category, keywords, allowed_roles, is_active, updated_at FROM faq_entries ORDER BY category, id"
    );
    res.json({ faqs: result.rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

function normalizeRoles(input) {
  const roles = Array.isArray(input) ? input : [];
  const cleaned = roles.filter((r) => VALID_ROLES.includes(r));
  return cleaned.length ? cleaned : ["all"];
}

// POST /api/ai-support/admin/faqs
router.post("/admin/faqs", requireAuth, requireSuperAdmin, async (req, res) => {
  try {
    const { question, answer, category, keywords, allowed_roles } = req.body || {};
    if (!question || !String(question).trim()) return res.status(400).json({ error: "Question is required" });
    if (!answer || !String(answer).trim()) return res.status(400).json({ error: "Answer is required" });

    const result = await pool.query(
      `INSERT INTO faq_entries (question, answer, category, keywords, allowed_roles, is_active)
       VALUES ($1, $2, $3, $4, $5::text[], TRUE)
       RETURNING id, question, answer, category, keywords, allowed_roles, is_active, updated_at`,
      [String(question).trim(), String(answer).trim(), category || "General", keywords || "", normalizeRoles(allowed_roles)]
    );
    await logAudit({ userId: req.user.id, organizationId: req.user.organization_id, action: "faq_created", status: "success", req, details: String(question).trim().slice(0, 100) });
    res.status(201).json({ faq: result.rows[0] });
  } catch (err) {
    if (err.code === "23505") return res.status(409).json({ error: "A FAQ with this question already exists" });
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// PUT /api/ai-support/admin/faqs/:id
router.put("/admin/faqs/:id", requireAuth, requireSuperAdmin, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const { question, answer, category, keywords, allowed_roles, is_active } = req.body || {};

    const result = await pool.query(
      `UPDATE faq_entries
          SET question = COALESCE($2, question),
              answer = COALESCE($3, answer),
              category = COALESCE($4, category),
              keywords = COALESCE($5, keywords),
              allowed_roles = COALESCE($6::text[], allowed_roles),
              is_active = COALESCE($7, is_active),
              updated_at = NOW()
        WHERE id = $1
        RETURNING id, question, answer, category, keywords, allowed_roles, is_active, updated_at`,
      [
        id,
        question != null ? String(question).trim() : null,
        answer != null ? String(answer).trim() : null,
        category != null ? category : null,
        keywords != null ? keywords : null,
        Array.isArray(allowed_roles) ? normalizeRoles(allowed_roles) : null,
        typeof is_active === "boolean" ? is_active : null,
      ]
    );
    if (result.rowCount === 0) return res.status(404).json({ error: "FAQ not found" });
    await logAudit({ userId: req.user.id, organizationId: req.user.organization_id, action: "faq_updated", status: "success", req, details: `FAQ ${id}` });
    res.json({ faq: result.rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// DELETE /api/ai-support/admin/faqs/:id
router.delete("/admin/faqs/:id", requireAuth, requireSuperAdmin, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const result = await pool.query("DELETE FROM faq_entries WHERE id = $1", [id]);
    if (result.rowCount === 0) return res.status(404).json({ error: "FAQ not found" });
    await logAudit({ userId: req.user.id, organizationId: req.user.organization_id, action: "faq_deleted", status: "success", req, details: `FAQ ${id}` });
    res.json({ message: "FAQ deleted" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

module.exports = router;
