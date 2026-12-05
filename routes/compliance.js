const express = require("express");
const pool = require("../config/db");
const admin = require("../config/firebase");
const requireAuth = require("../middleware/auth");
const requireRole = require("../middleware/roles");
const { getManagedDepartmentId } = require("../middleware/roles");
const logAudit = require("../utils/auditLog");
const computeStatus = require("../utils/computeCompliance");
const { deviceLabel, deviceNameSql } = require("../utils/deviceName");

const router = express.Router();

// GET /api/compliance   (SRS-011) — one row per device that has a policy assigned
router.get("/", requireAuth, async (req, res) => {
  try {
    const { search, status, page = 1, limit = 50, organization_id } = req.query;
    let { department_id } = req.query;
    const orgId = req.user.is_super_admin ? organization_id : req.user.organization_id;
    if (!orgId) return res.status(400).json({ error: "organization_id is required" });

    // Point 6B: a Department Manager only ever sees their own department's
    // compliance rows — overrides whatever department_id filter the request
    // asked for, same pattern as GET /api/devices. Not currently managing a
    // department means nothing to show.
    if (req.user.role === "DepartmentManager") {
      const managedDeptId = await getManagedDepartmentId(pool, req.user.id);
      if (!managedDeptId) return res.json({ compliance: [], total: 0, page: parseInt(page), limit: parseInt(limit) });
      department_id = managedDeptId;
    }

    // A device can carry several policies: every ACTIVE one is listed (comma separated)
    // and disabled policies are ignored. Devices that never enrolled (pending) are left out.
    const result = await pool.query(
      `SELECT DISTINCT ON (dv.id)
              dv.id, dv.device_uid, ${deviceNameSql("dv")} AS device_name, dv.model, dv.last_seen, dv.employee_name,
              e.name AS assigned_employee_name, e.role AS employee_role, dept.id AS department_id, dept.name AS department_name,
              pol.policy_id, pol.policy_name, pol.policy_version, pol.assigned_at
       FROM devices dv
       LEFT JOIN employees e ON e.device_id = dv.id
       LEFT JOIN departments dept ON dept.id = COALESCE(dv.department_id, e.department_id)
       LEFT JOIN LATERAL (
         SELECT (array_agg(x.id ORDER BY x.assigned_at DESC))[1] AS policy_id,
                string_agg(x.name, ', ' ORDER BY x.assigned_at) AS policy_name,
                string_agg(COALESCE(x.version::text, '—'), ', ' ORDER BY x.assigned_at) AS policy_version,
                MAX(x.assigned_at) AS assigned_at
         FROM (
           SELECT p.id, p.name, p.version, MAX(dp.assigned_at) AS assigned_at
           FROM device_policies dp JOIN policies p ON p.id = dp.policy_id
           WHERE dp.device_id = dv.id AND COALESCE(p.status, 'active') = 'active'
           GROUP BY p.id, p.name, p.version
         ) x
       ) pol ON TRUE
       WHERE dv.organization_id = $1 AND COALESCE(dv.status, '') <> 'pending'
       ORDER BY dv.id`,
      [orgId]
    );

    const rows = [];
    for (const device of result.rows) {
      let latestFailed = false;
      if (device.policy_id) {
        const failCheck = await pool.query(
          `SELECT c.id FROM commands c WHERE c.device_id = $1 AND c.status = 'failed' AND c.issued_at > $2 AND NOT EXISTS (SELECT 1 FROM commands c2 WHERE c2.device_id = c.device_id AND c2.command_type = c.command_type AND c2.status = 'executed' AND c2.issued_at > c.issued_at) LIMIT 1`,
          [device.id, device.assigned_at || new Date(0)]
        );
        latestFailed = failCheck.rows.length > 0;
      }
      // The shared helper says "Unknown" when no active policy is assigned; on this page
      // that is shown as "No Policy" (same wording as the summary card).
      const computed = computeStatus(device, latestFailed);
      const complianceStatus = computed === "Unknown" ? "No Policy" : computed;
      if (status && complianceStatus.toLowerCase().replace(" ", "-") !== status) continue;
      if (department_id && String(device.department_id) !== String(department_id)) continue;
      // A Department Manager's own device is handled by the Organization Admin only.
      if (req.user.role === "DepartmentManager" && device.employee_role === "DepartmentManager") continue;
      if (search) {
        const s = search.toLowerCase();
        const haystack = `${device.device_name} ${device.model} ${device.device_uid} ${device.assigned_employee_name || device.employee_name || ""}`.toLowerCase();
        if (!haystack.includes(s)) continue;
      }
      rows.push({ ...device, compliance_status: complianceStatus });
    }

    const offset = (parseInt(page) - 1) * parseInt(limit);
    const paged = rows.slice(offset, offset + parseInt(limit));

    res.json({ compliance: paged, total: rows.length, page: parseInt(page), limit: parseInt(limit) });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/compliance/summary   (SRS-011) — the 6 summary cards
router.get("/summary", requireAuth, async (req, res) => {
  try {
    const orgId = req.user.is_super_admin ? req.query.organization_id : req.user.organization_id;
    if (!orgId) return res.status(400).json({ error: "organization_id is required" });

    // Point 6B: same department scoping as the list endpoint above — a
    // Department Manager's summary cards only ever count their own
    // department's devices.
    let managedDeptId = null;
    if (req.user.role === "DepartmentManager") {
      managedDeptId = await getManagedDepartmentId(pool, req.user.id);
      if (!managedDeptId) {
        return res.json({ total_devices: 0, compliant_devices: 0, non_compliant_devices: 0, pending_sync: 0, failed_policies: 0, unassigned_devices: 0, compliance_percentage: 0 });
      }
    }

    const result = await pool.query(
      `SELECT DISTINCT ON (dv.id)
              dv.id, dv.last_seen,
              pol.assigned_at, pol.policy_id
       FROM devices dv
       LEFT JOIN employees e ON e.device_id = dv.id
       LEFT JOIN LATERAL (
         SELECT (array_agg(x.id ORDER BY x.assigned_at DESC))[1] AS policy_id,
                string_agg(x.name, ', ' ORDER BY x.assigned_at) AS policy_name,
                string_agg(COALESCE(x.version::text, '—'), ', ' ORDER BY x.assigned_at) AS policy_version,
                MAX(x.assigned_at) AS assigned_at
         FROM (
           SELECT p.id, p.name, p.version, MAX(dp.assigned_at) AS assigned_at
           FROM device_policies dp JOIN policies p ON p.id = dp.policy_id
           WHERE dp.device_id = dv.id AND COALESCE(p.status, 'active') = 'active'
           GROUP BY p.id, p.name, p.version
         ) x
       ) pol ON TRUE
       WHERE dv.organization_id = $1 AND COALESCE(dv.status, '') <> 'pending'
         ${managedDeptId ? "AND COALESCE(dv.department_id, e.department_id) = $2 AND NOT EXISTS (SELECT 1 FROM employees mgr_e WHERE mgr_e.device_id = dv.id AND mgr_e.role = 'DepartmentManager')" : ""}
       ORDER BY dv.id`,
      managedDeptId ? [orgId, managedDeptId] : [orgId]
    );

    // Devices without any active policy are counted separately ("No Policy") and are
    // not part of Total / Compliance %, which only covers devices that should be compliant.
    let compliant = 0, nonCompliant = 0, pendingSync = 0, failed = 0, noPolicy = 0;
    for (const device of result.rows) {
      if (!device.policy_id) { noPolicy++; continue; }
      const failCheck = await pool.query(
        `SELECT c.id FROM commands c WHERE c.device_id = $1 AND c.status = 'failed' AND c.issued_at > $2 AND NOT EXISTS (SELECT 1 FROM commands c2 WHERE c2.device_id = c.device_id AND c2.command_type = c.command_type AND c2.status = 'executed' AND c2.issued_at > c.issued_at) LIMIT 1`,
        [device.id, device.assigned_at || new Date(0)]
      );
      const s = computeStatus(device, failCheck.rows.length > 0);
      if (s === "Compliant") compliant++;
      else if (s === "Non-Compliant") nonCompliant++;
      else if (s === "Pending Sync") pendingSync++;
      else if (s === "Policy Failed") failed++;
    }

    const total = result.rows.length - noPolicy;
    res.json({
      total_devices: total,
      compliant_devices: compliant,
      non_compliant_devices: nonCompliant,
      pending_sync: pendingSync,
      failed_policies: failed,
      unassigned_devices: noPolicy,
      compliance_percentage: total > 0 ? Math.round((compliant / total) * 100) : 0,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// POST /api/compliance/sync   (SRS-011 FR-06) — force re-sync a device's policy
router.post("/sync", requireAuth, requireRole("OrganizationAdmin", "DepartmentManager"), async (req, res) => {
  try {
    const { device_uid } = req.body;
    if (!device_uid) return res.status(400).json({ error: "device_uid is required" });

    const orgId = req.user.organization_id;
    const deviceResult = await pool.query(
      `SELECT dv.*, COALESCE(dv.department_id, e.department_id) AS effective_department_id, e.role AS employee_role
       FROM devices dv LEFT JOIN employees e ON e.device_id = dv.id
       WHERE dv.device_uid = $1 AND dv.organization_id = $2`,
      [device_uid, orgId]
    );
    const device = deviceResult.rows[0];
    if (!device) return res.status(404).json({ error: "Selected device does not exist" });
    // A Department Manager can only sync devices of their own department (not a manager's device).
    if (req.user.role === "DepartmentManager") {
      const managedDeptId = await getManagedDepartmentId(pool, req.user.id);
      if (!managedDeptId || String(device.effective_department_id) !== String(managedDeptId) || device.employee_role === "DepartmentManager") {
        return res.status(404).json({ error: "Selected device does not exist" });
      }
    }
    if (!device.fcm_token) return res.status(400).json({ error: "Sync will occur later — device is currently offline" });

    const commandLog = await pool.query(
      `INSERT INTO commands (device_id, command_type, issued_by, status) VALUES ($1, 'refresh_policy', $2, 'pending') RETURNING *`,
      [device.id, req.user.id]
    );
    try {
      await admin.messaging().send({ token: device.fcm_token, data: { command: "refresh_policy", command_id: String(commandLog.rows[0].id) } });
      await pool.query("UPDATE commands SET status = 'sent' WHERE id = $1", [commandLog.rows[0].id]);
    } catch (err) {
      await pool.query("UPDATE commands SET status = 'failed', error_message = $1 WHERE id = $2", [err.message, commandLog.rows[0].id]);
      return res.status(502).json({ error: "Unable to synchronize" });
    }

    await logAudit({ userId: req.user.id, organizationId: orgId, action: "compliance_force_sync", status: "success", req, details: deviceLabel(device), deviceId: device.id });
    res.json({ message: "Sync requested" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

module.exports = router;
