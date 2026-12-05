// Central authorization + conversation logic for the Live Chat feature.
//
// ALL access decisions for chat live here and are derived from the
// authenticated user's server-side identity (req.user / socket user) —
// never from anything the client sends. Both the REST routes and the
// Socket.IO gateway call into this module so the two can never disagree.
//
// Access matrix (see feature spec):
//   SuperAdmin    -> every superadmin_private conversation, nothing else
//   OrgAdmin      -> own organization's group conversation + own superadmin_private
//                    + own direct chats with Department Managers of the same org
//   DeptManager   -> own organization's group conversation
//                    + direct chats an Organization Admin opened with them
//   Employee      -> no access at all

const pool = require("../config/db");

const ROLES = {
  SUPER_ADMIN: "SuperAdmin",
  ORG_ADMIN: "OrganizationAdmin",
  DEPT_MANAGER: "DepartmentManager",
};

const TYPES = {
  ORGANIZATION_GROUP: "organization_group",
  SUPERADMIN_PRIVATE: "superadmin_private",
  DEPARTMENT_DIRECT: "department_direct",
};

// The dashboard carries both a `role` string and an `is_super_admin` flag;
// Super Admin wins if the two ever disagree.
function getRoleName(user) {
  if (!user) return null;
  if (user.is_super_admin) return ROLES.SUPER_ADMIN;
  return user.role || null;
}

function canUseChat(user) {
  const role = getRoleName(user);
  return role === ROLES.SUPER_ADMIN || role === ROLES.ORG_ADMIN || role === ROLES.DEPT_MANAGER;
}

// ---- Conversation resolution (get-or-create) -------------------------------

// ONE organization group conversation per organization. The partial unique
// index guarantees this even under concurrent creation: a losing insert
// raises 23505 and we simply re-read the winner's row.
async function ensureOrgGroupConversation(organizationId, createdBy) {
  if (!organizationId) return null;
  const existing = await pool.query(
    `SELECT * FROM chat_conversations
      WHERE conversation_type = $1 AND organization_id = $2`,
    [TYPES.ORGANIZATION_GROUP, organizationId]
  );
  if (existing.rows[0]) return existing.rows[0];

  try {
    const inserted = await pool.query(
      `INSERT INTO chat_conversations
         (conversation_type, organization_id, title, created_by)
       VALUES ($1, $2, $3, $4)
       RETURNING *`,
      [TYPES.ORGANIZATION_GROUP, organizationId, "Department Coordination", createdBy || null]
    );
    return inserted.rows[0];
  } catch (err) {
    if (err.code === "23505") {
      const again = await pool.query(
        `SELECT * FROM chat_conversations
          WHERE conversation_type = $1 AND organization_id = $2`,
        [TYPES.ORGANIZATION_GROUP, organizationId]
      );
      return again.rows[0];
    }
    throw err;
  }
}

// ONE private Super Admin conversation per Organization Admin.
async function ensureSuperAdminPrivateConversation(orgAdminUser) {
  if (!orgAdminUser?.id) return null;
  const existing = await pool.query(
    `SELECT * FROM chat_conversations
      WHERE conversation_type = $1 AND owner_user_id = $2`,
    [TYPES.SUPERADMIN_PRIVATE, orgAdminUser.id]
  );
  if (existing.rows[0]) return existing.rows[0];

  try {
    const inserted = await pool.query(
      `INSERT INTO chat_conversations
         (conversation_type, organization_id, owner_user_id, title, created_by)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING *`,
      [
        TYPES.SUPERADMIN_PRIVATE,
        orgAdminUser.organization_id || null,
        orgAdminUser.id,
        "Super Admin",
        orgAdminUser.id,
      ]
    );
    return inserted.rows[0];
  } catch (err) {
    if (err.code === "23505") {
      const again = await pool.query(
        `SELECT * FROM chat_conversations
          WHERE conversation_type = $1 AND owner_user_id = $2`,
        [TYPES.SUPERADMIN_PRIVATE, orgAdminUser.id]
      );
      return again.rows[0];
    }
    throw err;
  }
}

// ONE direct conversation per (Organization Admin, Department Manager) pair.
// The manager must belong to the admin's own organization — that is checked
// here from the database, never trusted from the client.
async function ensureDirectConversation(orgAdminUser, managerId) {
  const id = Number.parseInt(managerId, 10);
  if (!orgAdminUser?.id || !orgAdminUser.organization_id || !Number.isInteger(id)) return null;

  const manager = await pool.query(
    `SELECT u.id, u.name
       FROM users u
       LEFT JOIN roles r ON r.id = u.role_id
      WHERE u.id = $1
        AND u.organization_id = $2
        AND COALESCE(u.is_super_admin, FALSE) = FALSE
        AND COALESCE(u.status, 'active') <> 'suspended'
        AND COALESCE(r.name, u.role) = $3`,
    [id, orgAdminUser.organization_id, ROLES.DEPT_MANAGER]
  );
  if (!manager.rows[0]) return null;

  const find = () => pool.query(
    `SELECT * FROM chat_conversations
      WHERE conversation_type = $1 AND owner_user_id = $2 AND peer_user_id = $3`,
    [TYPES.DEPARTMENT_DIRECT, orgAdminUser.id, id]
  );
  const existing = await find();
  if (existing.rows[0]) return existing.rows[0];

  try {
    const inserted = await pool.query(
      `INSERT INTO chat_conversations
         (conversation_type, organization_id, owner_user_id, peer_user_id, title, created_by)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING *`,
      [TYPES.DEPARTMENT_DIRECT, orgAdminUser.organization_id, orgAdminUser.id, id, manager.rows[0].name, orgAdminUser.id]
    );
    return inserted.rows[0];
  } catch (err) {
    if (err.code === "23505") return (await find()).rows[0];
    throw err;
  }
}

// ---- Access checks ----------------------------------------------------------

function canAccessConversation(user, conversation) {
  if (!user || !conversation) return false;
  const role = getRoleName(user);

  if (conversation.conversation_type === TYPES.ORGANIZATION_GROUP) {
    // Super Admin is explicitly excluded from department coordination.
    if (role !== ROLES.ORG_ADMIN && role !== ROLES.DEPT_MANAGER) return false;
    return Number(conversation.organization_id) === Number(user.organization_id);
  }

  if (conversation.conversation_type === TYPES.SUPERADMIN_PRIVATE) {
    if (role === ROLES.SUPER_ADMIN) return true;
    if (role === ROLES.ORG_ADMIN) return Number(conversation.owner_user_id) === Number(user.id);
    return false;
  }

  if (conversation.conversation_type === TYPES.DEPARTMENT_DIRECT) {
    if (Number(conversation.organization_id) !== Number(user.organization_id)) return false;
    if (role === ROLES.ORG_ADMIN) return Number(conversation.owner_user_id) === Number(user.id);
    if (role === ROLES.DEPT_MANAGER) return Number(conversation.peer_user_id) === Number(user.id);
    return false;
  }

  return false;
}

async function getConversationById(conversationId) {
  const id = Number.parseInt(conversationId, 10);
  if (!Number.isInteger(id)) return null;
  const result = await pool.query("SELECT * FROM chat_conversations WHERE id = $1", [id]);
  return result.rows[0] || null;
}

// ---- Recipients (dynamic, derived from live role/org data) ------------------

// Everyone who should receive a message for a conversation, computed from
// the current users table so role/org changes take effect immediately.
async function getConversationRecipientIds(conversation) {
  if (!conversation) return [];

  if (conversation.conversation_type === TYPES.ORGANIZATION_GROUP) {
    const result = await pool.query(
      `SELECT u.id FROM users u
         LEFT JOIN roles r ON r.id = u.role_id
        WHERE u.organization_id = $1
          AND COALESCE(u.is_super_admin, FALSE) = FALSE
          AND COALESCE(u.status, 'active') <> 'suspended'
          AND COALESCE(r.name, u.role) IN ($2, $3)`,
      [conversation.organization_id, ROLES.ORG_ADMIN, ROLES.DEPT_MANAGER]
    );
    return result.rows.map((row) => row.id);
  }

  if (conversation.conversation_type === TYPES.SUPERADMIN_PRIVATE) {
    const result = await pool.query(
      `SELECT id FROM users
        WHERE is_super_admin = TRUE AND COALESCE(status, 'active') <> 'suspended'`
    );
    const ids = result.rows.map((row) => row.id);
    if (conversation.owner_user_id) ids.push(conversation.owner_user_id);
    return [...new Set(ids)];
  }

  if (conversation.conversation_type === TYPES.DEPARTMENT_DIRECT) {
    return [conversation.owner_user_id, conversation.peer_user_id].filter(Boolean);
  }

  return [];
}

// ---- Conversation list for the sidebar -------------------------------------

// Summaries of every conversation the user may open, including last message
// preview and per-user unread count.
async function listConversationsForUser(user) {
  const role = getRoleName(user);
  const ids = [];

  if (role === ROLES.SUPER_ADMIN) {
    const result = await pool.query(
      `SELECT id FROM chat_conversations WHERE conversation_type = $1`,
      [TYPES.SUPERADMIN_PRIVATE]
    );
    result.rows.forEach((row) => ids.push(row.id));
  } else if (role === ROLES.ORG_ADMIN) {
    const group = await ensureOrgGroupConversation(user.organization_id, user.id);
    if (group) ids.push(group.id);
    const priv = await ensureSuperAdminPrivateConversation(user);
    if (priv) ids.push(priv.id);
    const directs = await pool.query(
      `SELECT id FROM chat_conversations
        WHERE conversation_type = $1 AND owner_user_id = $2 AND organization_id = $3`,
      [TYPES.DEPARTMENT_DIRECT, user.id, user.organization_id]
    );
    directs.rows.forEach((row) => ids.push(row.id));
  } else if (role === ROLES.DEPT_MANAGER) {
    const group = await ensureOrgGroupConversation(user.organization_id, user.id);
    if (group) ids.push(group.id);
    // Only chats the Organization Admin has actually written in, so an
    // opened-but-empty conversation does not clutter the manager's list.
    const directs = await pool.query(
      `SELECT c.id FROM chat_conversations c
        WHERE c.conversation_type = $1 AND c.peer_user_id = $2 AND c.organization_id = $3
          AND EXISTS (SELECT 1 FROM chat_messages m WHERE m.conversation_id = c.id AND m.deleted_at IS NULL)`,
      [TYPES.DEPARTMENT_DIRECT, user.id, user.organization_id]
    );
    directs.rows.forEach((row) => ids.push(row.id));
  }

  if (ids.length === 0) return [];

  const rows = await pool.query(
    `SELECT c.id, c.conversation_type, c.organization_id, c.owner_user_id, c.title,
            c.last_message_at,
            o.name AS organization_name,
            ou.name AS owner_name,
            ou.avatar_url AS owner_avatar_url,
            c.peer_user_id,
            pu.name AS peer_name,
            pu.avatar_url AS peer_avatar_url,
            (SELECT d.name FROM departments d WHERE d.manager_id = pu.id LIMIT 1) AS peer_department_name,
            (SELECT sa.avatar_url FROM users sa
              WHERE sa.is_super_admin = TRUE AND COALESCE(sa.status, 'active') <> 'suspended'
                AND sa.avatar_url IS NOT NULL
              ORDER BY sa.id LIMIT 1) AS super_admin_avatar_url,
            lm.body AS last_body, lm.created_at AS last_created_at, lm.sender_id AS last_sender_id,
            ls.name AS last_sender_name
       FROM chat_conversations c
       LEFT JOIN organizations o ON o.id = c.organization_id
       LEFT JOIN users ou ON ou.id = c.owner_user_id
       LEFT JOIN users pu ON pu.id = c.peer_user_id
       LEFT JOIN LATERAL (
         SELECT m.body, m.created_at, m.sender_id
           FROM chat_messages m
          WHERE m.conversation_id = c.id AND m.deleted_at IS NULL
          ORDER BY m.id DESC LIMIT 1
       ) lm ON TRUE
       LEFT JOIN users ls ON ls.id = lm.sender_id
      WHERE c.id = ANY($1::int[])`,
    [ids]
  );

  const unreadRows = await pool.query(
    `SELECT m.conversation_id, COUNT(*)::int AS unread
       FROM chat_messages m
       LEFT JOIN chat_participants p
              ON p.conversation_id = m.conversation_id AND p.user_id = $1
      WHERE m.conversation_id = ANY($2::int[])
        AND m.sender_id <> $1
        AND m.deleted_at IS NULL
        AND m.created_at > COALESCE(p.last_read_at, TIMESTAMP '1970-01-01')
      GROUP BY m.conversation_id`,
    [user.id, ids]
  );
  const unreadMap = {};
  unreadRows.rows.forEach((row) => { unreadMap[row.conversation_id] = row.unread; });

  return rows.rows.map((row) => {
    // For a direct chat, describe the OTHER person from the viewer's side.
    const direct = row.conversation_type === TYPES.DEPARTMENT_DIRECT;
    const viewerIsOwner = Number(row.owner_user_id) === Number(user.id);
    const counterpart = !direct ? {} : viewerIsOwner
      ? {
        counterpart_id: row.peer_user_id,
        counterpart_name: row.peer_name,
        counterpart_avatar_url: row.peer_avatar_url || null,
        counterpart_role: ROLES.DEPT_MANAGER,
        counterpart_department: row.peer_department_name || null,
      }
      : {
        counterpart_id: row.owner_user_id,
        counterpart_name: row.owner_name,
        counterpart_avatar_url: row.owner_avatar_url || null,
        counterpart_role: ROLES.ORG_ADMIN,
        counterpart_department: null,
      };
    return {
    ...counterpart,
    id: row.id,
    conversation_type: row.conversation_type,
    organization_id: row.organization_id,
    organization_name: row.organization_name,
    owner_user_id: row.owner_user_id,
    owner_name: row.owner_name,
    owner_avatar_url: row.owner_avatar_url || null,
    super_admin_avatar_url: row.super_admin_avatar_url || null,
    title: row.title,
    last_message_at: row.last_message_at,
    last_message_preview: row.last_body || null,
    last_sender_name: row.last_sender_name || null,
    unread_count: unreadMap[row.id] || 0,
    };
  });
}

// ---- Participants + read state ---------------------------------------------

async function ensureParticipant(conversationId, userId, roleName) {
  await pool.query(
    `INSERT INTO chat_participants (conversation_id, user_id, role_in_chat, last_read_at)
     VALUES ($1, $2, $3, NULL)
     ON CONFLICT (conversation_id, user_id) DO NOTHING`,
    [conversationId, userId, roleName || null]
  );
}

// Readable display names for a conversation, used by the chat header.
async function getConversationParticipantNames(conversation) {
  const ids = await getConversationRecipientIds(conversation);
  if (ids.length === 0) return [];
  const result = await pool.query(
    `SELECT id, name, COALESCE(is_super_admin, FALSE) AS is_super_admin, role
       FROM users WHERE id = ANY($1::int[])`,
    [ids]
  );
  return result.rows;
}

module.exports = {
  ROLES,
  TYPES,
  getRoleName,
  canUseChat,
  canAccessConversation,
  ensureOrgGroupConversation,
  ensureSuperAdminPrivateConversation,
  ensureDirectConversation,
  getConversationById,
  getConversationRecipientIds,
  getConversationParticipantNames,
  listConversationsForUser,
  ensureParticipant,
};
