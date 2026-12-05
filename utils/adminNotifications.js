// Central administrator-notification service.
//
// Single source of truth for creating admin-side alerts (the in-dashboard
// notification bell). Every event site calls into this module instead of
// writing notification SQL inline, so routing, de-duplication and
// multi-tenant isolation are enforced in one place.
//
// Design rules (see feature spec):
//   * Persistence is the source of truth — rows live in `admin_notifications`.
//   * A notification failure must NEVER break the original business
//     operation (support ticket, enrollment, …) — every export here
//     swallows its own errors and logs them.
//   * Recipients are resolved server-side; callers never pass a
//     recipient from the client.
//   * Duplicate events are collapsed by a unique index on
//     (recipient_user_id, event_type, related_event_id).

const pool = require("../config/db");
const { CRITICAL_ACTIONS, CRITICAL_CATEGORIES } = require("./criticalActions");

const VALID_PRIORITIES = ["Low", "Medium", "High", "Critical"];

// Actions that have their own dedicated, richer notification path — the
// generic critical-security hook in utils/auditLog.js skips these so a
// single event never produces two alerts.
const DEDICATED_ACTION_SUPPRESSIONS = new Set([
  "login_failed",
  "employee_login_failed",
  "device_unenroll_requested",
  "geofence_exit",
]);

// Human-friendly labels + severity for critical audit actions we surface
// automatically (everything in CRITICAL_CATEGORIES that isn't suppressed).
const CRITICAL_ACTION_META = {
  command_wipe: { label: "Remote wipe issued", priority: "Critical" },
  command_factory_reset: { label: "Factory reset issued", priority: "Critical" },
  command_lock: { label: "Device locked by administrator", priority: "High" },
  organization_suspended: { label: "Organization suspended", priority: "Critical" },
  organization_deleted: { label: "Organization deleted", priority: "Critical" },
  device_removed: { label: "Device removed", priority: "High" },
  policy_deleted: { label: "Policy deleted", priority: "High" },
  employee_deleted: { label: "Employee deleted", priority: "High" },
};

// ---- Recipient resolution -------------------------------------------------

// Organization Admins of a given organization. Falls back to any active,
// non-super-admin dashboard user if no role_id was set consistently (the
// same resilience pattern used by the agent "Contact Admin" lookup).
async function getOrgAdminIds(organizationId) {
  if (!organizationId) return [];
  const preferred = await pool.query(
    `SELECT u.id FROM users u
       LEFT JOIN roles r ON u.role_id = r.id
      WHERE u.organization_id = $1
        AND COALESCE(u.is_super_admin, FALSE) = FALSE
        AND COALESCE(u.status, 'active') <> 'suspended'
        AND COALESCE(r.name, u.role) = 'OrganizationAdmin'`,
    [organizationId]
  );
  if (preferred.rows.length > 0) return preferred.rows.map((row) => row.id);

  const fallback = await pool.query(
    `SELECT id FROM users
      WHERE organization_id = $1
        AND COALESCE(is_super_admin, FALSE) = FALSE
        AND COALESCE(status, 'active') <> 'suspended'
      ORDER BY id ASC LIMIT 5`,
    [organizationId]
  );
  return fallback.rows.map((row) => row.id);
}

// Platform-level security administrators.
async function getSuperAdminIds() {
  const result = await pool.query(
    `SELECT id FROM users
      WHERE is_super_admin = TRUE AND COALESCE(status, 'active') <> 'suspended'`
  );
  return result.rows.map((row) => row.id);
}

// ---- Core insert ----------------------------------------------------------

/**
 * Insert one notification row for one recipient.
 * Returns the new row id, or null if it was a duplicate / failed.
 * Never throws.
 */
async function createAdminNotification({
  organizationId = null,
  recipientUserId,
  eventType,
  title,
  message = null,
  priority = "Medium",
  relatedDeviceId = null,
  relatedTicketId = null,
  relatedEventId = null,
  actionUrl = null,
}) {
  if (!recipientUserId || !eventType || !title) return null;
  const safePriority = VALID_PRIORITIES.includes(priority) ? priority : "Medium";
  try {
    const result = await pool.query(
      `INSERT INTO admin_notifications
         (organization_id, recipient_user_id, event_type, title, message, priority,
          related_device_id, related_ticket_id, related_event_id, action_url)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
       ON CONFLICT (recipient_user_id, event_type, related_event_id) DO NOTHING
       RETURNING id`,
      [
        organizationId, recipientUserId, eventType, title, message, safePriority,
        relatedDeviceId, relatedTicketId, relatedEventId, actionUrl,
      ]
    );
    return result.rows[0]?.id || null;
  } catch (err) {
    console.error("Admin notification insert failed:", err.message);
    return null;
  }
}

// Fan-out helper — write the same alert to every Organization Admin.
async function notifyOrganizationAdmins(payload) {
  try {
    const ids = await getOrgAdminIds(payload.organizationId);
    await Promise.all(ids.map((recipientUserId) => createAdminNotification({ ...payload, recipientUserId })));
  } catch (err) {
    console.error("notifyOrganizationAdmins failed:", err.message);
  }
}

// Fan-out helper — write the same alert to every Super Admin.
async function notifySuperAdmins(payload) {
  try {
    const ids = await getSuperAdminIds();
    await Promise.all(ids.map((recipientUserId) => createAdminNotification({ ...payload, recipientUserId })));
  } catch (err) {
    console.error("notifySuperAdmins failed:", err.message);
  }
}

// ---- Domain-specific builders --------------------------------------------

// A. Failed-login lockout (auth.js). Fired once per lockout event.
async function notifyFailedLoginLockout({ user, attempts, lockedUntil, ip }) {
  try {
    const isPlatformAccount = !!user.is_super_admin;
    const who = user.email || user.name || "an account";
    const when = new Date().toISOString();
    const lines = [
      `Account: ${who}`,
      `Failed attempts: ${attempts}`,
      `Locked until: ${lockedUntil ? new Date(lockedUntil).toLocaleString() : "—"}`,
      `Time: ${when}`,
    ];
    if (ip) lines.push(`Source IP: ${ip}`);

    const payload = {
      organizationId: user.organization_id || null,
      eventType: "failed_login",
      title: "Repeated failed login attempts — account locked",
      message: lines.join(" · "),
      priority: "Critical",
      relatedEventId: `login_lockout:${user.id}:${lockedUntil ? new Date(lockedUntil).toISOString() : when}`,
      actionUrl: isPlatformAccount ? "#critical" : "#activity",
    };

    if (isPlatformAccount) await notifySuperAdmins(payload);
    else await notifyOrganizationAdmins(payload);
  } catch (err) {
    console.error("notifyFailedLoginLockout failed:", err.message);
  }
}

// B. New support ticket from the Android agent (agent.js).
async function notifySupportTicket({ organizationId, ticketId, ticketNumber, deviceId, deviceName, employeeName, description }) {
  await notifyOrganizationAdmins({
    organizationId,
    eventType: "support_ticket",
    title: `New support ticket ${ticketNumber || ""}`.trim(),
    message: [
      employeeName ? `Employee: ${employeeName}` : null,
      deviceName ? `Device: ${deviceName}` : null,
      `Ticket: ${ticketNumber || ticketId}`,
      description ? `Issue: ${String(description).slice(0, 140)}` : null,
    ].filter(Boolean).join(" · "),
    priority: "High",
    relatedDeviceId: deviceId || null,
    relatedTicketId: ticketId || null,
    relatedEventId: `ticket:${ticketId}`,
    actionUrl: "#notifications",
  });
}

// C. Successful device enrollment (devices.js /confirm). Fired once.
async function notifyDeviceEnrolled({ organizationId, deviceId, deviceName, deviceUid, employeeName, departmentName }) {
  await notifyOrganizationAdmins({
    organizationId,
    eventType: "device_enrolled",
    title: "New device enrolled",
    message: [
      deviceName ? `Device: ${deviceName}` : null,
      deviceUid ? `Device ID: ${deviceUid}` : null,
      employeeName ? `Employee: ${employeeName}` : "Employee: unassigned",
      departmentName ? `Department: ${departmentName}` : null,
      `Enrolled: ${new Date().toISOString()}`,
    ].filter(Boolean).join(" · "),
    priority: "Medium",
    relatedDeviceId: deviceId || null,
    relatedEventId: `device_enroll:${deviceId}`,
    actionUrl: "#devices",
  });
}

// D. Device unenrollment request from the agent (agent.js).
async function notifyUnenrollRequest({ organizationId, deviceId, deviceName, employeeName, requestRef, reason }) {
  await notifyOrganizationAdmins({
    organizationId,
    eventType: "unenroll_request",
    title: "Device unenrollment request",
    message: [
      deviceName ? `Device: ${deviceName}` : null,
      employeeName ? `Employee: ${employeeName}` : null,
      requestRef ? `Request: ${requestRef}` : null,
      reason ? `Reason: ${String(reason).slice(0, 140)}` : null,
      `Submitted: ${new Date().toISOString()}`,
    ].filter(Boolean).join(" · "),
    priority: "High",
    relatedDeviceId: deviceId || null,
    relatedEventId: `unenroll:${requestRef || deviceId}`,
    actionUrl: "#notifications",
  });
}

// F. Geofence violation reported by the agent (agent.js).
async function notifyGeofenceViolation({ organizationId, deviceId, deviceName, deviceUid, departmentName, lat, lng }) {
  const location = (lat != null && lng != null) ? `${Number(lat).toFixed(5)}, ${Number(lng).toFixed(5)}` : "location unavailable";
  await notifyOrganizationAdmins({
    organizationId,
    eventType: "geofence_exit",
    title: "Geofence violation — device left its assigned area",
    message: [
      deviceName ? `Device: ${deviceName}` : null,
      deviceUid ? `Device ID: ${deviceUid}` : null,
      departmentName ? `Department: ${departmentName}` : null,
      `Location: ${location}`,
      `Time: ${new Date().toISOString()}`,
    ].filter(Boolean).join(" · "),
    priority: "High",
    relatedDeviceId: deviceId || null,
    relatedEventId: `geofence:${deviceId}:${Date.now()}`,
    actionUrl: "#devicemap",
  });
}

// E. Generic critical/security event, driven automatically from the audit
// log for every CRITICAL_ACTIONS entry that doesn't have its own handler.
async function notifyCriticalFromAudit({ action, organizationId, details, auditId, deviceId }) {
  if (!action || !CRITICAL_ACTIONS.includes(action)) return;
  if (DEDICATED_ACTION_SUPPRESSIONS.has(action)) return;

  const meta = CRITICAL_ACTION_META[action] || { label: "Critical security event", priority: "Critical" };
  const isPlatformAction = action.startsWith("organization_");

  const payload = {
    organizationId: organizationId || null,
    eventType: "security_event",
    title: meta.label,
    message: [action, details].filter(Boolean).join(" — "),
    priority: meta.priority,
    relatedDeviceId: deviceId || null,
    relatedEventId: auditId != null ? `audit:${auditId}` : null,
    actionUrl: isPlatformAction ? "#critical" : "#activity",
  };

  // Organization suspension/deletion has no usable org scope for the
  // affected org's admins — route those to platform security admins.
  if (isPlatformAction) await notifySuperAdmins(payload);
  else if (organizationId) await notifyOrganizationAdmins(payload);
}

module.exports = {
  VALID_PRIORITIES,
  createAdminNotification,
  notifyOrganizationAdmins,
  notifySuperAdmins,
  getOrgAdminIds,
  getSuperAdminIds,
  notifyFailedLoginLockout,
  notifySupportTicket,
  notifyDeviceEnrolled,
  notifyUnenrollRequest,
  notifyGeofenceViolation,
  notifyCriticalFromAudit,
  CRITICAL_CATEGORIES,
};
