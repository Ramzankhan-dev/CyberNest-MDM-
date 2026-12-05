const express = require("express");
const pool = require("../config/db");
const admin = require("../config/firebase");
const requireAuth = require("../middleware/auth");
const requireRole = require("../middleware/roles");
const { getManagedDepartmentId } = require("../middleware/roles");

const canSend = requireRole("OrganizationAdmin", "DepartmentManager");
const logAudit = require("../utils/auditLog");
const { deviceNameSql, replaceDeviceUidsWithNames } = require("../utils/deviceName");

const router = express.Router();

const VALID_TYPES = ["Announcement", "Security Alert", "Policy Update", "Maintenance Notice", "Emergency Alert", "Custom Message"];
const VALID_PRIORITIES = ["Low", "Medium", "High", "Critical"];

// Point 6C: a Department Manager's notifications never leave their own
// department. Called right after validation, before either send/schedule
// inserts a row — rewrites the resolved target in place so every path
// downstream (delivery, audit log, history table) sees the already-scoped
// values, rather than trusting the client to only ever ask for its own
// department. Returns an error string to send back, or null if OK to proceed.
async function scopeTargetToOwnDepartment(req, target) {
  if (req.user.role !== "DepartmentManager") return null;

  const managedDeptId = await getManagedDepartmentId(pool, req.user.id);
  if (!managedDeptId) return "You are not currently managing a department";

  if (target.target_device_uid) {
    // A device-level target must still belong to the manager's own department.
    const check = await pool.query(
      `SELECT 1 FROM devices d LEFT JOIN employees e ON e.device_id = d.id
       WHERE d.device_uid = $1 AND d.organization_id = $2 AND COALESCE(d.department_id, e.department_id) = $3`,
      [target.target_device_uid, req.user.organization_id, managedDeptId]
    );
    if (check.rows.length === 0) return "You can only notify devices in your own department";
    target.target_department_id = null; // device_uid takes precedence in resolveTargetDevices — keep it unambiguous
  } else {
    // No device picked — whatever department (or "everyone") was requested,
    // a manager's broadcast always resolves to their own department only.
    target.target_department_id = managedDeptId;
  }
  return null;
}

// A Department Manager only sees notifications they sent themselves, plus ones the admin sent
// to their department or to devices of their department — never org-wide ones or other departments'.
// Returns an SQL condition (or "" for other roles) and pushes its params.
async function managerVisibility(req, params, alias = "n") {
  if (req.user.role !== "DepartmentManager") return "";
  const deptId = (await getManagedDepartmentId(pool, req.user.id)) || 0;
  params.push(req.user.id, deptId);
  const u = params.length - 1, d = params.length;
  return `(${alias}.sent_by = $${u} OR ${alias}.target_department_id = $${d} OR ${alias}.target_device_uid IN (
    SELECT dv.device_uid FROM devices dv LEFT JOIN employees e ON e.device_id = dv.id WHERE COALESCE(dv.department_id, e.department_id) = $${d}))`;
}

// Resolves the device list for a given target, shared by send/resend/scheduler
async function resolveTargetDevices(organizationId, targetDeviceUid, targetDepartmentId) {
  if (targetDeviceUid) {
    const r = await pool.query(
      "SELECT * FROM devices WHERE device_uid = $1 AND organization_id = $2 AND fcm_token IS NOT NULL",
      [targetDeviceUid, organizationId]
    );
    return r.rows;
  }
  if (targetDepartmentId) {
    const r = await pool.query(
      `SELECT d.* FROM devices d JOIN employees e ON e.device_id = d.id JOIN departments dep ON e.department_id = dep.id
       WHERE dep.id = $1 AND dep.organization_id = $2 AND d.fcm_token IS NOT NULL`,
      [targetDepartmentId, organizationId]
    );
    return r.rows;
  }
  const r = await pool.query("SELECT * FROM devices WHERE organization_id = $1 AND fcm_token IS NOT NULL", [organizationId]);
  return r.rows;
}

// Actually delivers a notification row to its target devices, updates counts/status
async function deliverNotification(notificationId) {
  const notifResult = await pool.query("SELECT * FROM notifications WHERE id = $1", [notificationId]);
  const notif = notifResult.rows[0];
  if (!notif || notif.status === "cancelled") return;

  const devices = await resolveTargetDevices(notif.organization_id, notif.target_device_uid, notif.target_department_id);
  let sentCount = 0, failedCount = 0;

  for (const device of devices) {
    try {
      await admin.messaging().send({
        token: device.fcm_token,
        data: {
          notification_id: String(notif.id),
          notification_message: notif.message,
          notification_title: notif.title || "",
          notification_priority: notif.priority || "Medium",
          notification_type: notif.notification_type || "Custom Message",
        },
      });
      sentCount++;
    } catch (err) {
      failedCount++;
      console.error(`Failed to notify device ${device.device_uid}: ${err.message}`);
    }
  }

  const newStatus = devices.length === 0 ? "failed" : failedCount === devices.length ? "failed" : "delivered";
  await pool.query(
    "UPDATE notifications SET device_count = $1, failed_count = $2, status = $3, sent_at = NOW() WHERE id = $4",
    [sentCount, failedCount, newStatus, notificationId]
  );
}

// A lightweight in-process scheduler — delivers scheduled notifications whose
// time has come. Rows are claimed atomically (scheduled -> sending) so the same
// notification is never delivered twice, even if two checks overlap.
//
// Render's free tier puts the server to sleep when there is no traffic, so a
// notification can't go out while the server is asleep. processDueNotifications()
// therefore also runs right after start-up (server.js), which delivers anything
// that became due during the sleep. To keep the server awake, point a free
// uptime pinger (e.g. cron-job.org / UptimeRobot) at GET / every 10 minutes.
async function processDueNotifications() {
  try {
    const due = await pool.query(
      `UPDATE notifications SET status = 'sending'
       WHERE status = 'scheduled' AND scheduled_at <= NOW()
       RETURNING id`
    );
    for (const row of due.rows) {
      try {
        await deliverNotification(row.id);
      } catch (err) {
        console.error(`Scheduled notification ${row.id} failed:`, err.message);
        await pool.query("UPDATE notifications SET status = 'failed' WHERE id = $1 AND status = 'sending'", [row.id]).catch(() => {});
      }
    }
  } catch (err) {
    console.error("Scheduled notification check failed:", err.message);
  }
}

const schedulerTimer = setInterval(processDueNotifications, 30000);
if (schedulerTimer.unref) schedulerTimer.unref();

// POST /api/notifications/send   (SRS-014 FR-01/02/03) — send immediately
router.post("/send", requireAuth, canSend, async (req, res) => {
  try {
    const { title, message, notification_type, priority } = req.body;
    const target = { target_device_uid: req.body.target_device_uid || null, target_department_id: req.body.target_department_id || null };
    if (!title || !title.trim()) return res.status(400).json({ error: "Notification title is required" });
    if (!message || !message.trim()) return res.status(400).json({ error: "Notification message is required" });
    if (notification_type && !VALID_TYPES.includes(notification_type)) return res.status(400).json({ error: "Invalid notification type" });
    if (priority && !VALID_PRIORITIES.includes(priority)) return res.status(400).json({ error: "Invalid priority" });

    const scopeError = await scopeTargetToOwnDepartment(req, target);
    if (scopeError) return res.status(403).json({ error: scopeError });

    const insertResult = await pool.query(
      `INSERT INTO notifications (title, message, notification_type, priority, target_device_uid, target_department_id, sent_by, sent_by_name, organization_id, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'sending') RETURNING *`,
      [title.trim(), message.trim(), notification_type || "Custom Message", priority || "Medium", target.target_device_uid, target.target_department_id, req.user.id, req.user.email, req.user.organization_id]
    );
    const notif = insertResult.rows[0];

    await deliverNotification(notif.id);
    const final = await pool.query("SELECT * FROM notifications WHERE id = $1", [notif.id]);

    await logAudit({ userId: req.user.id, organizationId: req.user.organization_id, action: "notification_sent", status: "success", req, details: title });
    res.json({ message: "Notification sent", sent_to: final.rows[0].device_count, notification: final.rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// POST /api/notifications/schedule   (SRS-014 FR-04)
router.post("/schedule", requireAuth, canSend, async (req, res) => {
  try {
    const { title, message, notification_type, priority, scheduled_at } = req.body;
    const target = { target_device_uid: req.body.target_device_uid || null, target_department_id: req.body.target_department_id || null };
    if (!title || !title.trim()) return res.status(400).json({ error: "Notification title is required" });
    if (!message || !message.trim()) return res.status(400).json({ error: "Notification message is required" });
    if (!scheduled_at) return res.status(400).json({ error: "scheduled_at is required" });
    if (new Date(scheduled_at) <= new Date()) return res.status(400).json({ error: "Schedule time must be in the future" });

    const scopeError = await scopeTargetToOwnDepartment(req, target);
    if (scopeError) return res.status(403).json({ error: scopeError });

    const result = await pool.query(
      `INSERT INTO notifications (title, message, notification_type, priority, target_device_uid, target_department_id, sent_by, sent_by_name, organization_id, scheduled_at, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'scheduled') RETURNING *`,
      [title.trim(), message.trim(), notification_type || "Custom Message", priority || "Medium", target.target_device_uid, target.target_department_id, req.user.id, req.user.email, req.user.organization_id, scheduled_at]
    );

    await logAudit({ userId: req.user.id, organizationId: req.user.organization_id, action: "notification_scheduled", status: "success", req, details: title });
    res.status(201).json({ message: "Notification scheduled", notification: result.rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// PATCH /api/notifications/:id/cancel   (SRS-014 FR-07, BR-03)
router.patch("/:id/cancel", requireAuth, canSend, async (req, res) => {
  try {
    const { id } = req.params;
    // A Department Manager can only cancel notifications they scheduled themselves.
    const ownOnly = req.user.role === "DepartmentManager";
    const result = await pool.query(
      `UPDATE notifications SET status = 'cancelled'
       WHERE id = $1 AND organization_id = $2 AND status = 'scheduled'${ownOnly ? " AND sent_by = $3" : ""} RETURNING *`,
      ownOnly ? [id, req.user.organization_id, req.user.id] : [id, req.user.organization_id]
    );
    if (result.rows.length === 0) return res.status(409).json({ error: "Only scheduled notifications that haven't been sent yet can be cancelled" });

    await logAudit({ userId: req.user.id, organizationId: req.user.organization_id, action: "notification_cancelled", status: "success", req });
    res.json({ message: "Notification cancelled", notification: result.rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// POST /api/notifications/:id/resend   (SRS-014 table action — Resend)
router.post("/:id/resend", requireAuth, canSend, async (req, res) => {
  try {
    const { id } = req.params;
    const existing = await pool.query("SELECT * FROM notifications WHERE id = $1 AND organization_id = $2", [id, req.user.organization_id]);
    if (existing.rows.length === 0) return res.status(404).json({ error: "Notification not found" });
    // A Department Manager can only resend notifications they sent themselves.
    if (req.user.role === "DepartmentManager" && String(existing.rows[0].sent_by) !== String(req.user.id)) {
      return res.status(404).json({ error: "Notification not found" });
    }

    await deliverNotification(id);
    const final = await pool.query("SELECT * FROM notifications WHERE id = $1", [id]);

    await logAudit({ userId: req.user.id, organizationId: req.user.organization_id, action: "notification_resent", status: "success", req });
    res.json({ message: "Notification resent", notification: final.rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/notifications/stats   (SRS-014) — the 6 dashboard cards
router.get("/stats", requireAuth, async (req, res) => {
  try {
    const params = [req.user.organization_id];
    const vis = await managerVisibility(req, params);
    const where = `n.organization_id = $1${vis ? " AND " + vis : ""}`;
    const count = async (extra = "") => parseInt((await pool.query(`SELECT COUNT(*) FROM notifications n WHERE ${where}${extra}`, params)).rows[0].count);
    const total = { rows: [{ count: await count() }] };
    const sentToday = { rows: [{ count: await count(" AND n.sent_at::date = CURRENT_DATE") }] };
    const scheduled = { rows: [{ count: await count(" AND n.status = 'scheduled'") }] };
    const delivered = { rows: [{ count: await count(" AND n.status = 'delivered'") }] };
    const failed = { rows: [{ count: await count(" AND n.status = 'failed'") }] };

    res.json({
      total_notifications: parseInt(total.rows[0].count),
      sent_today: parseInt(sentToday.rows[0].count),
      scheduled: parseInt(scheduled.rows[0].count),
      delivered: parseInt(delivered.rows[0].count),
      failed: parseInt(failed.rows[0].count),
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/notifications   (SRS-014) — history with search/filter/pagination
router.get("/", requireAuth, async (req, res) => {
  try {
    const { search, notification_type, priority, status, page = 1, limit = 30 } = req.query;
    const conditions = ["n.organization_id = $1"];
    const params = [req.user.organization_id];
    const vis = await managerVisibility(req, params);
    if (vis) conditions.push(vis);

    if (search) {
      params.push(`%${search}%`);
      conditions.push(`(n.title ILIKE $${params.length} OR n.message ILIKE $${params.length}
        OR EXISTS (SELECT 1 FROM devices sd WHERE sd.device_uid = n.target_device_uid AND sd.organization_id = n.organization_id AND sd.device_name ILIKE $${params.length}))`);
    }
    if (notification_type) {
      params.push(notification_type);
      conditions.push(`n.notification_type = $${params.length}`);
    }
    if (priority) {
      params.push(priority);
      conditions.push(`n.priority = $${params.length}`);
    }
    if (status) {
      params.push(status);
      conditions.push(`n.status = $${params.length}`);
    }

    const filterParamCount = params.length;
    const offset = (parseInt(page) - 1) * parseInt(limit);
    params.push(parseInt(limit), offset);

    const result = await pool.query(
      `SELECT n.*, dep.name AS department_name,
              CASE WHEN tdv.id IS NOT NULL THEN ${deviceNameSql("tdv")} END AS target_device_name
       FROM notifications n
       LEFT JOIN departments dep ON n.target_department_id = dep.id
       LEFT JOIN devices tdv ON tdv.device_uid = n.target_device_uid AND tdv.organization_id = n.organization_id
       WHERE ${conditions.join(" AND ")}
       ORDER BY COALESCE(n.scheduled_at, n.sent_at) DESC
       LIMIT $${params.length - 1} OFFSET $${params.length}`,
      params
    );
    const countResult = await pool.query(`SELECT COUNT(*) FROM notifications n WHERE ${conditions.join(" AND ")}`, params.slice(0, filterParamCount));

    res.json({ notifications: result.rows, total: parseInt(countResult.rows[0].count), page: parseInt(page), limit: parseInt(limit) });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/notifications/requests — requests coming FROM devices (unenroll request,
// support ticket). They are also kept in the audit log; this feed shows them in the
// Notification center and drives the dashboard pop-up. Organization Admin: all;
// Department Manager: only their own department's devices.
const DEVICE_REQUEST_LABELS = {
  device_unenroll_requested: "Unenroll request",
  support_ticket_created: "Support ticket",
};
router.get("/requests", requireAuth, async (req, res) => {
  try {
    const actions = Object.keys(DEVICE_REQUEST_LABELS);
    let result;
    if (req.user.is_super_admin) {
      return res.json({ requests: [] });
    } else if (req.user.role === "OrganizationAdmin") {
      result = await pool.query(
        `SELECT id, action, details, created_at FROM audit_logs
          WHERE organization_id = $1 AND action = ANY($2::text[])
          ORDER BY id DESC LIMIT 50`,
        [req.user.organization_id, actions]
      );
    } else if (req.user.role === "DepartmentManager") {
      // Only requests from devices of the manager's own department (not the manager's own device).
      const deptId = (await getManagedDepartmentId(pool, req.user.id)) || 0;
      result = await pool.query(
        `SELECT al.id, al.action, al.details, al.created_at FROM audit_logs al
           JOIN devices dv ON dv.id = al.device_id
           LEFT JOIN employees e ON e.device_id = dv.id
          WHERE al.organization_id = $1 AND al.action = ANY($2::text[])
            AND COALESCE(dv.department_id, e.department_id) = $3
            AND NOT EXISTS (SELECT 1 FROM employees mgr_e WHERE mgr_e.device_id = dv.id AND mgr_e.role = 'DepartmentManager')
          ORDER BY al.id DESC LIMIT 50`,
        [req.user.organization_id, actions, deptId]
      );
    } else {
      return res.json({ requests: [] });
    }
    await replaceDeviceUidsWithNames(pool, result.rows, { organizationId: req.user.organization_id });
    res.json({ requests: result.rows.map((r) => ({ ...r, type: DEVICE_REQUEST_LABELS[r.action] })) });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

module.exports = router;
module.exports.processDueNotifications = processDueNotifications;
