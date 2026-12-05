const express = require("express");
const pool = require("../config/db");
const requireAuth = require("../middleware/auth");
const requireRole = require("../middleware/roles");
const logAudit = require("../utils/auditLog");
const { deviceNameSql } = require("../utils/deviceName");
const { checkPreApprovedForToken } = require("../utils/preApprovedDevices");

const router = express.Router();

// POST /api/enrollment/profiles   (SRS-013 FR-01)
router.post("/profiles", requireAuth, requireRole("OrganizationAdmin"), async (req, res) => {
  try {
    const { name, default_policy_id, default_department_id, token_expiry_hours, organization_id, require_employee_login } = req.body;
    const orgId = req.user.is_super_admin ? (organization_id || req.user.organization_id) : req.user.organization_id;

    if (!name || !name.trim()) return res.status(400).json({ error: "Profile name is required" });

    // Token expiry: a whole number of hours, at least 1 (default 24).
    let expiryHours = 24;
    if (token_expiry_hours !== undefined && token_expiry_hours !== null && token_expiry_hours !== "") {
      expiryHours = Number(token_expiry_hours);
      if (!Number.isInteger(expiryHours) || expiryHours < 1) {
        return res.status(400).json({ error: "Token expiry must be a whole number of hours, 1 or more" });
      }
    }

    // The default policy / department must belong to the same organization.
    if (default_policy_id) {
      const p = await pool.query("SELECT 1 FROM policies WHERE id = $1 AND organization_id = $2", [default_policy_id, orgId]);
      if (p.rows.length === 0) return res.status(400).json({ error: "Default policy not found" });
    }
    if (default_department_id) {
      const d = await pool.query("SELECT 1 FROM departments WHERE id = $1 AND organization_id = $2", [default_department_id, orgId]);
      if (d.rows.length === 0) return res.status(400).json({ error: "Default department not found" });
    }

    const result = await pool.query(
      `INSERT INTO enrollment_profiles (organization_id, name, default_policy_id, default_department_id, token_expiry_hours, require_employee_login)
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
      [orgId, name.trim(), default_policy_id || null, default_department_id || null, expiryHours, !!require_employee_login]
    );

    await logAudit({ userId: req.user.id, organizationId: orgId, action: "enrollment_profile_created", status: "success", req, details: name });
    res.status(201).json({ message: "Enrollment profile created", profile: result.rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/enrollment/profiles
router.get("/profiles", requireAuth, async (req, res) => {
  try {
    const orgId = req.user.is_super_admin ? req.query.organization_id : req.user.organization_id;
    if (!orgId) return res.status(400).json({ error: "organization_id is required" });

    const result = await pool.query(
      `SELECT ep.*, p.name AS policy_name, d.name AS department_name
       FROM enrollment_profiles ep
       LEFT JOIN policies p ON ep.default_policy_id = p.id
       LEFT JOIN departments d ON ep.default_department_id = d.id
       WHERE ep.organization_id = $1 ORDER BY ep.created_at DESC`,
      [orgId]
    );
    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// DELETE /api/enrollment/profiles/:id
router.delete("/profiles/:id", requireAuth, requireRole("OrganizationAdmin"), async (req, res) => {
  try {
    const { id } = req.params;
    // Only a profile of the admin's own organization can be deleted.
    const owned = await pool.query("SELECT id, name FROM enrollment_profiles WHERE id = $1 AND organization_id = $2", [id, req.user.organization_id]);
    if (owned.rows.length === 0) return res.status(404).json({ error: "Profile not found" });

    await pool.query("UPDATE devices SET enrollment_profile_id = NULL WHERE enrollment_profile_id = $1 AND organization_id = $2", [id, req.user.organization_id]);
    await pool.query("DELETE FROM enrollment_profiles WHERE id = $1 AND organization_id = $2", [id, req.user.organization_id]);
    await logAudit({ userId: req.user.id, organizationId: req.user.organization_id, action: "enrollment_profile_deleted", status: "success", req, details: owned.rows[0].name });
    res.json({ message: "Enrollment profile deleted" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/enrollment/history   (SRS-013) — enrollment table (device/org/employee/method/status/dates)
router.get("/history", requireAuth, async (req, res) => {
  try {
    const orgId = req.user.is_super_admin ? req.query.organization_id : req.user.organization_id;
    if (!orgId) return res.status(400).json({ error: "organization_id is required" });

    const result = await pool.query(
      `SELECT dv.id, dv.device_uid, ${deviceNameSql("dv")} AS device_name, dv.model, dv.status, dv.enrollment_method, dv.enrolled_at, dv.last_seen,
              dv.token_expires_at, e.name AS assigned_employee_name, dv.employee_name, ep.name AS profile_name
       FROM devices dv
       LEFT JOIN employees e ON e.device_id = dv.id
       LEFT JOIN enrollment_profiles ep ON dv.enrollment_profile_id = ep.id
       WHERE dv.organization_id = $1
       ORDER BY dv.enrolled_at DESC
       LIMIT 200`,
      [orgId]
    );
    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/enrollment/validate/:device_uid   (Called by the Android agent, no login yet)
// SRS-A02 — runs BEFORE /api/devices/confirm. Read-only: lets the agent
// show a confirmation summary (org, policy, profile) and catch an
// expired/invalid/already-used code without side effects, so the user
// can back out before anything is actually registered.
router.get("/validate/:device_uid", async (req, res) => {
  const { device_uid } = req.params;
  try {
    const result = await pool.query(
      `SELECT dv.device_uid, dv.status, dv.fcm_token, dv.token_expires_at, dv.enrollment_method,
              dv.id, dv.organization_id, dv.pre_approved_device_id,
              org.name AS organization_name,
              ep.name AS enrollment_profile_name,
              ep.require_employee_login,
              p.name AS policy_name
       FROM devices dv
       LEFT JOIN organizations org ON dv.organization_id = org.id
       LEFT JOIN enrollment_profiles ep ON dv.enrollment_profile_id = ep.id
       LEFT JOIN policies p ON ep.default_policy_id = p.id
       WHERE dv.device_uid = $1`,
      [device_uid]
    );
    const device = result.rows[0];

    if (!device) {
      await logAudit({ action: "device_enrollment_validate", status: "failed", req, details: `${device_uid} — not found` });
      return res.status(404).json({ error: "Invalid enrollment code" });
    }
    if (device.token_expires_at && new Date(device.token_expires_at) < new Date()) {
      await logAudit({ action: "device_enrollment_validate", status: "failed", req, details: `${device_uid} — token expired` });
      return res.status(410).json({ error: "Enrollment token has expired" });
    }
    // FR-10 / BR-03: a device that already completed /confirm (has an
    // FCM token from a previous run) is already managed — block re-use
    // of the same code rather than silently re-registering it.
    if (device.fcm_token) {
      await logAudit({ action: "device_enrollment_validate", status: "failed", req, details: `${device_uid} — already enrolled` });
      return res.status(409).json({ error: "This device is already managed" });
    }

    // QR bound to a pre-approved company device: check the phone's hardware now
    // (the agent sends serial_number / imei1 / imei2 as query parameters) so a
    // personal phone is refused before anything is shown. /confirm checks again.
    let preApprovedName = null;
    if (device.pre_approved_device_id) {
      const hw = { serial_number: req.query.serial_number, imei1: req.query.imei1, imei2: req.query.imei2 };
      const check = await checkPreApprovedForToken(pool, device, hw, { requireHardware: !!req.query.serial_number || !!req.query.hw });
      if (check.error) {
        await logAudit({
          organizationId: device.organization_id,
          action: check.status === 403 ? "device_hardware_verification_failed" : "device_enrollment_validate",
          status: "failed", req,
          details: `${device_uid} — ${check.record ? check.record.device_name + ": " : ""}${check.error} (reported serial ${req.query.serial_number || "none"})`,
        });
        return res.status(check.status).json({ error: check.error });
      }
      preApprovedName = check.record.device_name;
    }

    await logAudit({ action: "device_enrollment_validate", status: "success", req, details: device_uid });
    res.json({
      valid: true,
      organization_name: device.organization_name || "Unknown Organization",
      enrollment_profile_name: device.enrollment_profile_name || null,
      policy_name: device.policy_name || null,
      enrollment_method: device.enrollment_method || "QR Code",
      require_employee_login: !!device.require_employee_login,
      hardware_verification_required: !!device.pre_approved_device_id,
      pre_approved_device_name: preApprovedName,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

module.exports = router;
