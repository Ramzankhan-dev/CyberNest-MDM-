// Device policy assignment audit trail + shared lookups for the dashboard's
// Device Details -> Policy tab.
//
// device_policies holds only what is assigned RIGHT NOW. Every assign /
// unassign is also written to device_policy_history so the dashboard can
// show the complete log (assigned AND unassigned entries).
//
// "Currently assigned policy" and "Assignment history" both read from the
// same source (device_policies + policies.status) so they can never disagree.
const { getManagedDepartmentId } = require("../middleware/roles");
const { isActive } = require("./policyCommands");

// Best-effort: an audit-log failure must never break the assignment itself.
async function recordPolicyEvent(db, { deviceId, policyId, policyName = null, action, userId = null, source = null }) {
  if (!deviceId || !policyId || !action) return;
  try {
    await db.query(
      `INSERT INTO device_policy_history (device_id, policy_id, policy_name, action, performed_by, source)
       VALUES ($1, $2, COALESCE($3, (SELECT name FROM policies WHERE id = $2)), $4, $5, $6)`,
      [deviceId, policyId, policyName, action, userId, source]
    );
  } catch (err) {
    console.error("device_policy_history insert failed:", err.message);
  }
}

// Records an "unassigned" entry for every policy currently on the device
// (or only `policyIds` when given). Call BEFORE deleting from device_policies.
async function recordUnassignAll(db, { deviceId, policyIds = null, userId = null, source = null }) {
  const params = [deviceId];
  let filter = "";
  if (policyIds && policyIds.length) {
    params.push(policyIds.map(String));
    filter = "AND dp.policy_id::text = ANY($2::text[])";
  }
  const rows = (await db.query(
    `SELECT DISTINCT dp.policy_id, p.name FROM device_policies dp JOIN policies p ON p.id = dp.policy_id
      WHERE dp.device_id = $1 ${filter}`,
    params
  )).rows;
  for (const r of rows) {
    await recordPolicyEvent(db, { deviceId, policyId: r.policy_id, policyName: r.name, action: "unassigned", userId, source });
  }
}

// Resolves :device_uid for a dashboard user with the SAME visibility rules as
// the device list (GET /api/devices). Returns the device row or null (-> 404).
async function findDeviceForUser(db, user, deviceUid) {
  const params = [deviceUid];
  let orgCondition = "";
  if (!user.is_super_admin) {
    params.push(user.organization_id);
    orgCondition = `AND dv.organization_id = $${params.length}`;
  }
  const found = await db.query(
    `SELECT dv.id, dv.device_uid, dv.organization_id,
            COALESCE(dv.department_id,
                     (SELECT e.department_id FROM employees e WHERE e.device_id = dv.id ORDER BY e.id LIMIT 1)) AS scope_department_id,
            EXISTS (SELECT 1 FROM employees m WHERE m.device_id = dv.id AND m.role = 'DepartmentManager') AS held_by_manager
       FROM devices dv
      WHERE dv.device_uid = $1 ${orgCondition}`,
    params
  );
  const device = found.rows[0];
  if (!device) return null;

  if (user.role === "DepartmentManager") {
    if (device.held_by_manager) return null;
    const managedDeptId = await getManagedDepartmentId(db, user.id);
    const scope = device.scope_department_id;
    // Own department, or the unassigned pool — exactly what the device list shows.
    const visible = scope == null || (managedDeptId != null && String(scope) === String(managedDeptId));
    if (!visible) return null;
  }
  return device;
}

// Policies assigned to the device right now, newest assignment first,
// each flagged with is_active (assigned AND the policy itself is enabled).
async function getCurrentAssignments(db, deviceId) {
  const rows = (await db.query(
    `SELECT p.*, MAX(dp.assigned_at) AS assigned_at
       FROM device_policies dp JOIN policies p ON p.id = dp.policy_id
      WHERE dp.device_id = $1
      GROUP BY p.id
      ORDER BY MAX(dp.assigned_at) DESC NULLS LAST, p.id DESC`,
    [deviceId]
  )).rows;
  return rows.map((p) => ({ ...p, is_active: isActive(p) }));
}

const FLAG_COLUMNS = [
  "camera_blocked", "bluetooth_blocked", "wifi_restricted", "mobile_data_blocked", "usb_transfer_blocked",
  "screenshot_blocked", "usb_debugging_blocked", "mobile_hotspot_blocked", "airplane_mode_blocked",
  "location_services_blocked", "factory_reset_blocked", "prevent_unknown_sources", "prevent_play_store",
  "kiosk_mode", "password_required", "blocked_apps", "working_hours_start", "working_hours_end",
];

// Full audit log for the device, newest first. Each entry:
//   action: "assigned" | "unassigned"
//   state:  "active"     – this assignment is in force now
//           "disabled"   – still assigned, but the policy is disabled
//           "replaced"   – an older assignment of a policy that was re-assigned later
//           "unassigned" – the assignment was removed (or this is the removal entry)
async function getAssignmentHistory(db, deviceId) {
  const current = await getCurrentAssignments(db, deviceId);
  const currentById = new Map(current.map((p) => [String(p.id), p]));

  let events = [];
  try {
    events = (await db.query(
      `SELECT h.id AS event_id, h.policy_id, h.policy_name, h.action, h.source, h.created_at,
              u.name AS performed_by_name, ${FLAG_COLUMNS.map((c) => `p.${c}`).join(", ")}, p.name AS live_name, p.status AS policy_status
         FROM device_policy_history h
         LEFT JOIN policies p ON p.id = h.policy_id
         LEFT JOIN users u ON u.id = h.performed_by
        WHERE h.device_id = $1
        ORDER BY h.created_at DESC, h.id DESC`,
      [deviceId]
    )).rows;
  } catch (err) {
    // Table not created yet (ensureSchema failed) — fall back to current assignments only.
    console.error("device_policy_history read failed:", err.message);
  }

  // Make sure every current assignment has an "assigned" entry, even if it
  // predates the audit table (or the audit insert failed).
  const latestAssignSeen = new Set();
  for (const e of events) if (e.action === "assigned") latestAssignSeen.add(String(e.policy_id));
  for (const p of current) {
    if (!latestAssignSeen.has(String(p.id))) {
      const synth = { event_id: `current-${p.id}`, policy_id: p.id, policy_name: p.name, action: "assigned", source: null,
        created_at: p.assigned_at, performed_by_name: null, live_name: p.name, policy_status: p.status };
      for (const c of FLAG_COLUMNS) synth[c] = p[c];
      events.push(synth);
    }
  }
  events.sort((a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0));

  // Walking newest -> oldest: the newest event of a still-assigned policy is the
  // live one; an older "assigned" entry ended either by an unassign (the next
  // newer event for that policy) or by the same policy being applied again.
  const newerAction = new Map();
  return events.map((e) => {
    const key = String(e.policy_id);
    const next = newerAction.get(key); // undefined = this is the newest event for the policy
    newerAction.set(key, e.action);
    let state = "unassigned";
    if (e.action === "assigned") {
      if (next === undefined && currentById.has(key)) {
        state = currentById.get(key).is_active ? "active" : "disabled";
      } else if (next === "assigned") {
        state = "replaced";
      }
    }
    const { live_name, ...rest } = e;
    return { ...rest, id: e.policy_id, name: live_name || e.policy_name, state, is_current: state === "active" || state === "disabled" };
  });
}

module.exports = { recordPolicyEvent, recordUnassignAll, findDeviceForUser, getCurrentAssignments, getAssignmentHistory };
