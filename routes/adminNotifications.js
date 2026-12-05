const express = require("express");
const pool = require("../config/db");
const requireAuth = require("../middleware/auth");

const router = express.Router();

const VALID_PRIORITIES = ["Low", "Medium", "High", "Critical"];

// Every route here is scoped to the CALLER's own receiver id —
// recipient_user_id is never taken from the client, so one admin can
// never read, mutate or delete another admin's (or organization's)
// notifications. Multi-tenant isolation is enforced by this filter.

// GET /api/admin-notifications
//   ?status=unread|read   ?priority=Critical   ?event_type=support_ticket
//   ?page=1&limit=30      ?after_id=<id>  (incremental poll — newest-first
//                                         is flipped to oldest-first so the
//                                         client receives new items in order)
router.get("/", requireAuth, async (req, res) => {
  try {
    const { status, priority, event_type, page = 1, limit = 30, after_id } = req.query;
    const conditions = ["recipient_user_id = $1"];
    const params = [req.user.id];

    if (status === "unread") conditions.push("is_read = FALSE");
    else if (status === "read") conditions.push("is_read = TRUE");

    if (priority && VALID_PRIORITIES.includes(priority)) {
      params.push(priority);
      conditions.push(`priority = $${params.length}`);
    }
    if (event_type) {
      params.push(event_type);
      conditions.push(`event_type = $${params.length}`);
    }

    const isPoll = after_id !== undefined && after_id !== "";
    if (isPoll) {
      params.push(parseInt(after_id, 10) || 0);
      conditions.push(`id > $${params.length}`);
    }

    const where = conditions.join(" AND ");
    const filterParamCount = params.length;

    const safeLimit = Math.min(parseInt(limit, 10) || 30, 100);
    const offset = isPoll ? 0 : (Math.max(parseInt(page, 10) || 1, 1) - 1) * safeLimit;
    params.push(safeLimit, offset);
    const order = isPoll ? "id ASC" : "created_at DESC, id DESC";

    const list = await pool.query(
      `SELECT * FROM admin_notifications WHERE ${where} ORDER BY ${order} LIMIT $${params.length - 1} OFFSET $${params.length}`,
      params
    );

    const unread = await pool.query(
      "SELECT COUNT(*) FROM admin_notifications WHERE recipient_user_id = $1 AND is_read = FALSE",
      [req.user.id]
    );

    let total = null;
    if (!isPoll) {
      const count = await pool.query(
        `SELECT COUNT(*) FROM admin_notifications WHERE ${where}`,
        params.slice(0, filterParamCount)
      );
      total = parseInt(count.rows[0].count, 10);
    }

    res.json({
      notifications: list.rows,
      unread_count: parseInt(unread.rows[0].count, 10),
      total,
      page: parseInt(page, 10) || 1,
      limit: safeLimit,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/admin-notifications/unread-count — lightweight badge feed.
router.get("/unread-count", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT COUNT(*) FROM admin_notifications WHERE recipient_user_id = $1 AND is_read = FALSE",
      [req.user.id]
    );
    res.json({ unread_count: parseInt(result.rows[0].count, 10) });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// PATCH /api/admin-notifications/:id/read
router.patch("/:id/read", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `UPDATE admin_notifications
          SET is_read = TRUE, read_at = NOW()
        WHERE id = $1 AND recipient_user_id = $2 AND is_read = FALSE
        RETURNING id`,
      [req.params.id, req.user.id]
    );
    // A row already read (or not ours) is a no-op, not an error.
    res.json({ message: "Marked as read", updated: result.rows.length });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// PATCH /api/admin-notifications/read-all
router.patch("/read-all", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `UPDATE admin_notifications
          SET is_read = TRUE, read_at = NOW()
        WHERE recipient_user_id = $1 AND is_read = FALSE`,
      [req.user.id]
    );
    res.json({ message: "All marked as read", updated: result.rowCount });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// DELETE /api/admin-notifications/:id
router.delete("/:id", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      "DELETE FROM admin_notifications WHERE id = $1 AND recipient_user_id = $2",
      [req.params.id, req.user.id]
    );
    if (result.rowCount === 0) return res.status(404).json({ error: "Notification not found" });
    res.json({ message: "Notification deleted" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

module.exports = router;
