// Runs small, idempotent migrations when the server starts, so a fresh
// database (or a teammate's Supabase) gets the columns/tables these features
// need without anyone running SQL by hand. Every statement is IF NOT EXISTS,
// so it is safe to run on every boot.
const pool = require("../config/db");

const STATEMENTS = [
  // Profile picture
  `ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url TEXT`,
  // Policy: restrict mobile data (same behaviour as the Wi-Fi restriction)
  `ALTER TABLE policies ADD COLUMN IF NOT EXISTS mobile_data_blocked BOOLEAN DEFAULT FALSE`,
  // Live Chat "last seen"
  `ALTER TABLE users ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMP`,
  // Device Name from Pre-Approved Devices + device link on audit events
  // (unique indexes and backfill: migrations/035_unique_device_name.sql)
  `ALTER TABLE devices ADD COLUMN IF NOT EXISTS device_name VARCHAR(100)`,
  `ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS device_id INT`,
  // Admin notification bell
  `CREATE TABLE IF NOT EXISTS admin_notifications (
     id SERIAL PRIMARY KEY,
     organization_id INT REFERENCES organizations(id) ON DELETE CASCADE,
     recipient_user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     event_type VARCHAR(50) NOT NULL,
     title VARCHAR(200) NOT NULL,
     message TEXT,
     priority VARCHAR(20) NOT NULL DEFAULT 'Medium',
     related_device_id INT,
     related_ticket_id INT,
     related_event_id VARCHAR(200),
     action_url VARCHAR(100),
     is_read BOOLEAN NOT NULL DEFAULT FALSE,
     read_at TIMESTAMP,
     created_at TIMESTAMP DEFAULT NOW()
   )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS uniq_admin_notifications_event
     ON admin_notifications (recipient_user_id, event_type, related_event_id)`,
  `CREATE INDEX IF NOT EXISTS idx_admin_notifications_recipient
     ON admin_notifications (recipient_user_id, is_read, id DESC)`,
  // Live Chat
  `CREATE TABLE IF NOT EXISTS chat_conversations (
     id SERIAL PRIMARY KEY,
     conversation_type VARCHAR(30) NOT NULL,
     organization_id INT REFERENCES organizations(id) ON DELETE CASCADE,
     owner_user_id INT REFERENCES users(id) ON DELETE CASCADE,
     title VARCHAR(150),
     created_by INT,
     last_message_at TIMESTAMP,
     created_at TIMESTAMP DEFAULT NOW(),
     updated_at TIMESTAMP DEFAULT NOW()
   )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS uniq_chat_org_group
     ON chat_conversations (organization_id) WHERE conversation_type = 'organization_group'`,
  `CREATE UNIQUE INDEX IF NOT EXISTS uniq_chat_superadmin_private
     ON chat_conversations (owner_user_id) WHERE conversation_type = 'superadmin_private'`,
  `CREATE TABLE IF NOT EXISTS chat_participants (
     id SERIAL PRIMARY KEY,
     conversation_id INT NOT NULL REFERENCES chat_conversations(id) ON DELETE CASCADE,
     user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     role_in_chat VARCHAR(30),
     last_read_at TIMESTAMP,
     joined_at TIMESTAMP DEFAULT NOW(),
     UNIQUE (conversation_id, user_id)
   )`,
  `CREATE TABLE IF NOT EXISTS chat_messages (
     id SERIAL PRIMARY KEY,
     conversation_id INT NOT NULL REFERENCES chat_conversations(id) ON DELETE CASCADE,
     sender_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     message_type VARCHAR(20) NOT NULL DEFAULT 'text',
     body TEXT NOT NULL,
     created_at TIMESTAMP DEFAULT NOW(),
     edited_at TIMESTAMP,
     deleted_at TIMESTAMP
   )`,
  `CREATE INDEX IF NOT EXISTS idx_chat_messages_conversation
     ON chat_messages (conversation_id, id DESC)`,
  `CREATE TABLE IF NOT EXISTS chat_attachments (
     id SERIAL PRIMARY KEY,
     message_id INTEGER NOT NULL REFERENCES chat_messages(id) ON DELETE CASCADE,
     conversation_id INTEGER NOT NULL,
     file_name TEXT NOT NULL,
     mime_type TEXT NOT NULL,
     size_bytes INTEGER NOT NULL,
     data BYTEA NOT NULL,
     created_at TIMESTAMP DEFAULT NOW()
   )`,
  // AI Support Assistant: saved conversations + FAQ knowledge base.
  `CREATE TABLE IF NOT EXISTS ai_support_conversations (
     id SERIAL PRIMARY KEY,
     user_id INT NOT NULL,
     user_kind VARCHAR(20) NOT NULL DEFAULT 'user',
     organization_id INT REFERENCES organizations(id) ON DELETE CASCADE,
     title VARCHAR(150),
     created_at TIMESTAMP DEFAULT NOW(),
     updated_at TIMESTAMP DEFAULT NOW()
   )`,
  `CREATE INDEX IF NOT EXISTS idx_ai_support_conversations_owner
     ON ai_support_conversations (user_id, user_kind)`,
  `CREATE TABLE IF NOT EXISTS ai_support_messages (
     id SERIAL PRIMARY KEY,
     conversation_id INT NOT NULL REFERENCES ai_support_conversations(id) ON DELETE CASCADE,
     sender_type VARCHAR(20) NOT NULL,
     message_text TEXT NOT NULL,
     source VARCHAR(20),
     created_at TIMESTAMP DEFAULT NOW()
   )`,
  `CREATE INDEX IF NOT EXISTS idx_ai_support_messages_conversation
     ON ai_support_messages (conversation_id)`,
  `CREATE TABLE IF NOT EXISTS faq_entries (
     id SERIAL PRIMARY KEY,
     question VARCHAR(300) UNIQUE NOT NULL,
     answer TEXT NOT NULL,
     category VARCHAR(80),
     keywords TEXT,
     allowed_roles TEXT[] DEFAULT ARRAY['all'],
     is_active BOOLEAN DEFAULT TRUE,
     created_at TIMESTAMP DEFAULT NOW(),
     updated_at TIMESTAMP DEFAULT NOW()
   )`,
  `CREATE INDEX IF NOT EXISTS idx_faq_entries_category ON faq_entries (category)`,
  // Direct chat: Organization Admin <-> one Department Manager.
  // owner_user_id = the Organization Admin, peer_user_id = the manager.
  `ALTER TABLE chat_conversations ADD COLUMN IF NOT EXISTS peer_user_id INT REFERENCES users(id) ON DELETE CASCADE`,
  `CREATE UNIQUE INDEX IF NOT EXISTS uniq_chat_department_direct
     ON chat_conversations (owner_user_id, peer_user_id)
     WHERE conversation_type = 'department_direct'`,
  // Device Details -> Policy -> Assignment history (every assign / unassign).
  // See migrations/036_device_policy_history.sql.
  `CREATE TABLE IF NOT EXISTS device_policy_history (
     id SERIAL PRIMARY KEY,
     device_id INT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
     policy_id INT,
     policy_name VARCHAR(200),
     action VARCHAR(20) NOT NULL,
     performed_by INT,
     source VARCHAR(40),
     created_at TIMESTAMP DEFAULT NOW()
   )`,
  `CREATE INDEX IF NOT EXISTS idx_device_policy_history_device
     ON device_policy_history (device_id, created_at DESC)`,
  // Backfill: assignments that existed before the audit table get one "assigned" entry.
  `INSERT INTO device_policy_history (device_id, policy_id, policy_name, action, source, created_at)
   SELECT dp.device_id, dp.policy_id, p.name, 'assigned', 'backfill', COALESCE(dp.assigned_at, NOW())
     FROM device_policies dp JOIN policies p ON p.id = dp.policy_id
    WHERE NOT EXISTS (SELECT 1 FROM device_policy_history h
                       WHERE h.device_id = dp.device_id AND h.policy_id = dp.policy_id)`,
];

async function ensureSchema() {
  for (const sql of STATEMENTS) {
    try {
      await pool.query(sql);
    } catch (err) {
      console.error("Schema check failed:", err.message, "\n  ->", sql.split("\n")[0].trim());
    }
  }
  console.log("Schema check done");
}

module.exports = ensureSchema;
