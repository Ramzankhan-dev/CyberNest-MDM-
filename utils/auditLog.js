const pool = require("../config/db");
const { notifyCriticalFromAudit } = require("./adminNotifications");

// Reusable across every module — every SRS document asks for audit
// logging, so this one helper is called from many route files.
// deviceId (optional) ties an event to a device, so a Department Manager
// only sees events of devices in their own department.
//
// Returns the inserted audit_logs id (or null on failure) so callers can
// reference the event (e.g. an unenroll request reference number).
async function logAudit({ userId = null, organizationId = null, action, status, req, details = null, deviceId = null }) {
  const ip = req?.headers?.["x-forwarded-for"] || req?.socket?.remoteAddress || null;
  const browser = req?.headers?.["user-agent"] || null;
  let insertedId = null;
  try {
    if (deviceId != null) {
      try {
        const result = await pool.query(
          `INSERT INTO audit_logs (user_id, organization_id, action, status, ip_address, browser_info, details, device_id)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
          [userId, organizationId, action, status, ip, browser, details, deviceId]
        );
        insertedId = result.rows[0]?.id ?? null;
      } catch (err) {
        // audit_logs.device_id column not added yet — fall back and log without it
        const result = await pool.query(
          `INSERT INTO audit_logs (user_id, organization_id, action, status, ip_address, browser_info, details)
           VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
          [userId, organizationId, action, status, ip, browser, details]
        );
        insertedId = result.rows[0]?.id ?? null;
      }
    } else {
      const result = await pool.query(
        `INSERT INTO audit_logs (user_id, organization_id, action, status, ip_address, browser_info, details)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
        [userId, organizationId, action, status, ip, browser, details]
      );
      insertedId = result.rows[0]?.id ?? null;
    }
  } catch (err) {
    // Audit logging should never break the actual request
    console.error("Audit log failed:", err.message);
    return null;
  }

  // FR-50 / critical security events: automatically raise an admin
  // notification. Best-effort — it can never break the caller.
  try {
    await notifyCriticalFromAudit({ action, organizationId, details, auditId: insertedId, deviceId });
  } catch (err) {
    console.error("Critical notification hook failed:", err.message);
  }

  return insertedId;
}

module.exports = logAudit;
