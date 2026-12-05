const express = require("express");
const crypto = require("crypto");
const pool = require("../config/db");
const requireAuth = require("../middleware/auth");
const requireRole = require("../middleware/roles");
const { getManagedDepartmentId, blockSuperAdmin } = require("../middleware/roles");

const logAudit = require("../utils/auditLog");
const { notifyDeviceEnrolled } = require("../utils/adminNotifications");
const admin = require("../config/firebase");
const { getDevicePolicies, mergePolicies, pushView, buildCommandsForPolicy, buildUnblockDiff, getEffectivePolicyByUid } = require("../utils/policyCommands");
const { cleanImei } = require("../utils/imei");
const { resolveImeiForDevice } = require("../utils/imeiDedupe");
const { requireDevice, issueNewToken } = require("../middleware/deviceAuth");
const { installTemplateAppsOnDevice } = require("../utils/policyTemplates");
const { checkPreApprovedForToken } = require("../utils/preApprovedDevices");
const { deviceLabel } = require("../utils/deviceName");
const { getProtectedPackages } = require("../utils/protectedApps");
const { recordPolicyEvent, recordUnassignAll, findDeviceForUser, getCurrentAssignments, getAssignmentHistory } = require("../utils/devicePolicyHistory");

const router = express.Router();

// POST /api/devices/generate-token   (Organization Admin only —
// Department Managers may link an existing unassigned device to an
// employee in their department, but may not create new devices)
// Admin dashboard calls this to create a new enrollment code before
// handing a phone to IT for provisioning. Returns a device_uid that
// gets turned into a QR code on the frontend later.
router.post("/generate-token", requireAuth, requireRole("OrganizationAdmin"), async (req, res) => {
  try {
    const { employee_name, enrollment_profile_id, department_id, pre_approved_device_id } = req.body;
    const device_uid = crypto.randomBytes(8).toString("hex"); // e.g. "a1b2c3d4e5f6a7b8"
    // "unassigned" is a frontend-only pseudo-department (the "Unassigned
    // Devices" bucket) — it is not a real department id, so store null.
    const resolvedDepartmentId = (department_id && department_id !== "unassigned") ? department_id : null;

    // The profile and department must belong to the admin's own organization.
    if (resolvedDepartmentId) {
      const d = await pool.query("SELECT 1 FROM departments WHERE id = $1 AND organization_id = $2", [resolvedDepartmentId, req.user.organization_id]);
      if (d.rows.length === 0) return res.status(400).json({ error: "Department not found" });
    }

    // Required: every QR is bound to a pre-assigned (pre-approved) company
    // device of this organization — only a phone with that Serial Number (and
    // IMEI, if one was registered) can enroll with it.
    if (pre_approved_device_id === undefined || pre_approved_device_id === null || pre_approved_device_id === "") {
      return res.status(400).json({ error: "Select a pre-assigned device before generating an enrollment QR code" });
    }
    if (!/^\d+$/.test(String(pre_approved_device_id))) return res.status(400).json({ error: "Pre-assigned device not found" });
    const pa = await pool.query("SELECT id, status, device_name FROM pre_approved_devices WHERE id = $1 AND org_id = $2", [pre_approved_device_id, req.user.organization_id]);
    if (!pa.rows[0]) return res.status(400).json({ error: "Pre-assigned device not found" });
    if (pa.rows[0].status !== "available") return res.status(409).json({ error: "This pre-assigned device is already enrolled" });
    const preApprovedId = pa.rows[0].id;
    const deviceName = pa.rows[0].device_name;

    let expiryHours = 24;
    if (enrollment_profile_id) {
      const profile = await pool.query("SELECT token_expiry_hours FROM enrollment_profiles WHERE id = $1 AND organization_id = $2", [enrollment_profile_id, req.user.organization_id]);
      if (!profile.rows[0]) return res.status(400).json({ error: "Enrollment profile not found" });
      expiryHours = profile.rows[0].token_expiry_hours;
      // Profiles saved before expiry was validated may hold 0 / negative hours.
      if (!(Number(expiryHours) >= 1)) expiryHours = 24;
    } else {
      // SRS-017: fall back to the organization's configured default QR expiry
      const orgSettings = await pool.query("SELECT default_qr_expiry_hours FROM organization_settings WHERE organization_id = $1", [req.user.organization_id]);
      if (orgSettings.rows[0]) expiryHours = orgSettings.rows[0].default_qr_expiry_hours;
    }
    const tokenExpiresAt = new Date(Date.now() + expiryHours * 60 * 60 * 1000);

    const result = await pool.query(
      `INSERT INTO devices (device_uid, employee_name, status, organization_id, enrollment_profile_id, token_expires_at, department_id, pre_approved_device_id, device_name)
       VALUES ($1, $2, 'pending', $3, $4, $5, $6, $7, $8) RETURNING *`,
      [device_uid, employee_name || null, req.user.organization_id, enrollment_profile_id || null, tokenExpiresAt, resolvedDepartmentId, preApprovedId, deviceName]
    );

    res.status(201).json({ message: "Enrollment token generated", device: result.rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// POST /api/devices/confirm   (Called by the Android agent app itself, no login)
// The agent app sends this once, right after it reads the device_uid
// from the QR code during provisioning, to finish enrollment.
router.post("/confirm", async (req, res) => {
  try {
    const { device_uid, model, android_version, fcm_token, serial_number, imei1, imei2 } = req.body;
    const imei = req.body.imei || imei1;
    if (!device_uid) {
      return res.status(400).json({ error: "device_uid is required" });
    }

    // BR-03 (SRS-013): enrollment tokens expire after their configured validity period
    const existing = await pool.query("SELECT * FROM devices WHERE device_uid = $1", [device_uid]);
    const pendingDevice = existing.rows[0];
    if (!pendingDevice) {
      await logAudit({ action: "device_enrollment_confirm", status: "failed", req, details: `${device_uid} — not found` });
      return res.status(404).json({ error: "Invalid device_uid — enroll from the dashboard first" });
    }
    if (pendingDevice.token_expires_at && new Date(pendingDevice.token_expires_at) < new Date()) {
      await logAudit({ action: "device_enrollment_confirm", status: "failed", req, details: `${device_uid} — token expired` });
      return res.status(410).json({ error: "Enrollment token has expired" });
    }
    // An enrollment code can only be used once. Re-using it (e.g. from another
    // phone that saw the QR code) would take over the device's identity and
    // FCM token, so it is refused once the device has its device token.
    if (pendingDevice.device_token_hash) {
      await logAudit({ organizationId: pendingDevice.organization_id, action: "device_enrollment_confirm", status: "failed", req, details: `${device_uid} — already enrolled` });
      return res.status(409).json({ error: "This enrollment code has already been used" });
    }

    // Name assigned through Pre-Approved Devices (kept as-is for legacy devices).
    let assignedName = pendingDevice.device_name || null;

    // Pre-approved company device: the scanning phone's Serial Number (and IMEI,
    // when the admin registered one) must match, otherwise enrollment is refused
    // and the pre-approved device stays available.
    if (pendingDevice.pre_approved_device_id) {
      const check = await checkPreApprovedForToken(pool, pendingDevice, { serial_number, imei1, imei2, imei });
      if (check.error) {
        await logAudit({
          organizationId: pendingDevice.organization_id,
          action: check.status === 403 ? "device_hardware_verification_failed" : "device_enrollment_confirm",
          status: "failed", req,
          details: `${device_uid} — ${check.record ? check.record.device_name + ": " : ""}${check.error} (reported serial ${serial_number || "none"})`,
        });
        return res.status(check.status).json({ error: check.error });
      }
      assignedName = check.record.device_name;
      // Claim it atomically — two phones racing with QR codes for the same record can't both win.
      const claimed = await pool.query(
        `UPDATE pre_approved_devices SET status = 'enrolled', enrolled_device_id = $1, enrolled_at = NOW()
         WHERE id = $2 AND status = 'available' RETURNING id`,
        [pendingDevice.id, pendingDevice.pre_approved_device_id]
      );
      if (claimed.rows.length === 0) {
        return res.status(409).json({ error: "This company device is already enrolled — ask your administrator for a new QR code" });
      }
    }

    const result = await pool.query(
      `UPDATE devices
       SET imei = COALESCE($1, imei), model = $2, android_version = $3, fcm_token = $4,
           status = 'online', last_seen = NOW(),
           serial_number = COALESCE($6, serial_number), imei2 = COALESCE($7, imei2),
           device_name = $8
       WHERE device_uid = $5 RETURNING *`,
      [cleanImei(imei), model, android_version, fcm_token, device_uid,
       serial_number ? String(serial_number).trim().slice(0, 64) : null, cleanImei(imei2), assignedName]
    );

    const device = result.rows[0];
    // The device's own secret — returned once, in the body and in the
    // X-Device-Token-Issued header. Only its hash is stored.
    const deviceToken = await issueNewToken(device.id, res);
    await logAudit({ organizationId: device.organization_id, action: "device_enrollment_confirm", status: "success", req, details: deviceLabel(device), deviceId: device.id });

    // Admin notification bell: tell the Organization Admin, once, that enrollment
    // completed (de-duplicated on device id). Never breaks the enrollment response.
    try {
      let departmentName = null;
      if (device.department_id) {
        const dept = await pool.query("SELECT name FROM departments WHERE id = $1", [device.department_id]);
        departmentName = dept.rows[0]?.name || null;
      }
      await notifyDeviceEnrolled({
        organizationId: device.organization_id,
        deviceId: device.id,
        deviceName: deviceLabel(device),
        deviceUid: device.device_uid,
        employeeName: device.employee_name,
        departmentName,
      });
    } catch (notifyErr) {
      console.error("Device enrollment notification failed:", notifyErr.message);
    }

    // Top priority: the organization's Policy Template apps are assigned (Locked)
    // and their silent installs are pushed before anything else is sent.
    if (fcm_token) {
      try {
        await installTemplateAppsOnDevice(device, req);
      } catch (e) {
        console.error("Policy template install on enrollment failed:", e.message); // enrollment still succeeds
      }
    }

    // FR-09/FR-10 + BR-05: apply the enrollment profile's default policy
    // right away, the moment enrollment completes.
    if (device.enrollment_profile_id) {
      const profile = await pool.query("SELECT * FROM enrollment_profiles WHERE id = $1", [device.enrollment_profile_id]);
      const defaultPolicyId = profile.rows[0]?.default_policy_id;
      if (defaultPolicyId && fcm_token) {
        const policyResult = await pool.query("SELECT * FROM policies WHERE id = $1", [defaultPolicyId]);
        const policy = policyResult.rows[0];
        if (policy) {
          const commandTypes = [];
          if (policy.camera_blocked) commandTypes.push("block_camera");
          if (policy.bluetooth_blocked) commandTypes.push("block_bluetooth");
          if (policy.wifi_restricted) commandTypes.push("block_wifi");
          if (policy.mobile_data_blocked) commandTypes.push("block_mobile_data");
          if (policy.usb_transfer_blocked) commandTypes.push("block_usb");
          for (const cmdType of commandTypes) {
            try {
              const cmdLog = await pool.query(
                `INSERT INTO commands (device_id, command_type, status) VALUES ($1, $2, 'pending') RETURNING *`,
                [device.id, cmdType]
              );
              await admin.messaging().send({ token: fcm_token, data: { command: cmdType, command_id: String(cmdLog.rows[0].id) } });
              await pool.query("UPDATE commands SET status = 'sent' WHERE id = $1", [cmdLog.rows[0].id]);
            } catch (e) { /* best-effort — enrollment still succeeds either way */ }
          }
          const inserted = await pool.query(
            `INSERT INTO device_policies (device_id, policy_id)
             SELECT $1, $2 WHERE NOT EXISTS (SELECT 1 FROM device_policies WHERE device_id = $1 AND policy_id = $2)`,
            [device.id, policy.id]
          );
          if (inserted.rowCount) {
            await recordPolicyEvent(pool, { deviceId: device.id, policyId: policy.id, policyName: policy.name, action: "assigned", source: "enrollment" });
          }
        }
      }
    }

    const { device_token_hash, ...safeDevice } = device;
    res.json({ message: "Device enrolled successfully", device: safeDevice, device_token: deviceToken });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/devices   (Admin only) — SRS-007: search, filter, sort, pagination
router.get("/", requireAuth, async (req, res) => {
  try {
    const { search, status, department_id, android_version, sort, page = 1, limit = 50, organization_id } = req.query;
    const orgId = req.user.is_super_admin ? organization_id : req.user.organization_id;
    // Super Admin without organization_id = devices of all organizations
    // (dashboard Online / Offline cards).
    if (!orgId && !req.user.is_super_admin) return res.status(400).json({ error: "organization_id is required" });

    const conditions = [];
    const params = [];
    if (orgId) {
      params.push(orgId);
      conditions.push(`dv.organization_id = $${params.length}`);
    } else {
      conditions.push("TRUE");
    }

    if (search) {
      params.push(`%${search}%`);
      conditions.push(`(dv.device_name ILIKE $${params.length} OR dv.employee_name ILIKE $${params.length} OR dv.device_uid ILIKE $${params.length} OR dv.model ILIKE $${params.length} OR dv.imei ILIKE $${params.length} OR e.name ILIKE $${params.length} OR d.name ILIKE $${params.length})`);
    }
    if (req.user.role === "DepartmentManager") {
      // The device held by a Department Manager is managed by the Organization Admin only.
      conditions.push("NOT EXISTS (SELECT 1 FROM employees mgr_e WHERE mgr_e.device_id = dv.id AND mgr_e.role = 'DepartmentManager')");
      // A Department Manager only ever sees devices bound to their own
      // department (whether an employee has been assigned yet or not)
      // plus the truly-global unassigned pool — never another
      // department's still-unassigned devices. Overrides whatever
      // department_id filter the request asked for, rather than
      // trusting the client to only ever ask for their own.
      const managedDeptId = await getManagedDepartmentId(pool, req.user.id);
      const deptExpr = "COALESCE(dv.department_id, e.department_id)";
      if (department_id === "unassigned") {
        conditions.push(`${deptExpr} IS NULL`); // the Unassigned card: only the global pool
      } else if (department_id) {
        if (managedDeptId && String(department_id) === String(managedDeptId)) {
          params.push(managedDeptId);
          conditions.push(`${deptExpr} = $${params.length}`); // own department card: only own department
        } else {
          conditions.push("1 = 0"); // any other department: nothing
        }
      } else if (managedDeptId) {
        params.push(managedDeptId);
        conditions.push(`(${deptExpr} = $${params.length} OR ${deptExpr} IS NULL)`); // no card chosen: own + pool (e.g. device pickers)
      } else {
        conditions.push(`${deptExpr} IS NULL`); // not managing any department yet — sees only unassigned
      }
    } else if (department_id === "unassigned") {
      conditions.push("COALESCE(dv.department_id, e.department_id) IS NULL");
    } else if (department_id) {
      params.push(department_id);
      conditions.push(`COALESCE(dv.department_id, e.department_id) = $${params.length}`);
    }
    if (android_version) {
      params.push(android_version);
      conditions.push(`dv.android_version = $${params.length}`);
    }
    if (status === "online") conditions.push("dv.last_seen > NOW() - INTERVAL '90 seconds'");
    else if (status === "offline") conditions.push("(dv.last_seen IS NULL OR dv.last_seen <= NOW() - INTERVAL '90 seconds')");
    else if (status === "pending") conditions.push("dv.status = 'pending'");

    let orderBy = "dv.enrolled_at DESC";
    if (sort === "name") orderBy = "dv.device_name ASC NULLS LAST, dv.employee_name ASC";
    else if (sort === "battery") orderBy = "dv.battery_level DESC NULLS LAST";
    else if (sort === "android_version") orderBy = "dv.android_version ASC";
    else if (sort === "last_sync") orderBy = "dv.last_seen DESC NULLS LAST";

    const filterParamCount = params.length; // exact count of params actually used by `conditions` above
    const offset = (parseInt(page) - 1) * parseInt(limit);
    params.push(parseInt(limit), offset);

    const result = await pool.query(
      `SELECT dv.*, e.name AS assigned_employee_name, e.id AS assigned_employee_id,
              e.email AS assigned_employee_email, e.phone_number AS assigned_employee_phone, e.designation AS assigned_employee_designation,
              d.name AS department_name, ep.name AS enrollment_profile_name,
              (SELECT o.name FROM organizations o WHERE o.id = dv.organization_id) AS organization_name,
              CASE WHEN dv.enrollment_profile_id IS NOT NULL THEN 'Profile Enrollment' ELSE 'Normal Enrollment' END AS enrollment_type
       FROM devices dv
       LEFT JOIN employees e ON e.device_id = dv.id
       LEFT JOIN departments d ON d.id = COALESCE(dv.department_id, e.department_id)
       LEFT JOIN enrollment_profiles ep ON ep.id = dv.enrollment_profile_id
       WHERE ${conditions.join(" AND ")}
       ORDER BY ${orderBy}
       LIMIT $${params.length - 1} OFFSET $${params.length}`,
      params
    );

    const countResult = await pool.query(
      `SELECT COUNT(*) FROM devices dv
       LEFT JOIN employees e ON e.device_id = dv.id
       LEFT JOIN departments d ON d.id = COALESCE(dv.department_id, e.department_id)
       WHERE ${conditions.join(" AND ")}`,
      params.slice(0, filterParamCount)
    );

    res.json({ devices: result.rows, total: parseInt(countResult.rows[0].count), page: parseInt(page), limit: parseInt(limit) });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/devices/stats   (SRS-007) — the 6 device statistic cards
router.get("/stats", requireAuth, async (req, res) => {
  try {
    const orgId = req.user.is_super_admin ? req.query.organization_id : req.user.organization_id;
    if (!orgId) return res.status(400).json({ error: "organization_id is required" });

    const total = await pool.query("SELECT COUNT(*) FROM devices WHERE organization_id = $1", [orgId]);
    const online = await pool.query("SELECT COUNT(*) FROM devices WHERE organization_id = $1 AND last_seen > NOW() - INTERVAL '90 seconds'", [orgId]);
    const pending = await pool.query("SELECT COUNT(*) FROM devices WHERE organization_id = $1 AND status = 'pending'", [orgId]);
    const rooted = await pool.query("SELECT COUNT(*) FROM devices WHERE organization_id = $1 AND is_rooted = TRUE", [orgId]);
    const lockedCount = await pool.query(
      `SELECT COUNT(DISTINCT device_id) FROM commands c JOIN devices d ON c.device_id = d.id
       WHERE d.organization_id = $1 AND c.command_type = 'lock' AND c.status = 'executed'`,
      [orgId]
    );

    const totalCount = parseInt(total.rows[0].count);
    const onlineCount = parseInt(online.rows[0].count);

    res.json({
      total_devices: totalCount,
      online_devices: onlineCount,
      offline_devices: totalCount - onlineCount,
      pending_enrollment: parseInt(pending.rows[0].count),
      locked_devices: parseInt(lockedCount.rows[0].count),
      policy_violations: parseInt(rooted.rows[0].count),
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// ---------------------------------------------------------------------------
// GET /api/devices/map   (Super Admin, Organization Admin, Department Manager)
//
// Feeds the dashboard's "Device Map" page: every registered device the caller
// may see, with its last-known GPS fix, plus summary counts and the data for
// the filter dropdowns.
//
// Reuses existing data only — no new tables or columns:
//   * location  -> devices.last_lat / last_lng / last_location_at
//                  (written by POST /api/agent/location after a "locate_device"
//                   command, and by POST /api/agent/geofence-alert)
//   * status    -> devices.last_seen (written by the 30 s heartbeat). Online =
//                  heartbeat within the last 90 s, exactly like GET /api/devices.
//                  Status is NEVER derived from whether a GPS fix exists.
//   * employee / department -> same joins GET /api/devices already uses.
//
// Tenant isolation is enforced here, not in the frontend:
//   * Organization Admin -> always their own JWT's organization_id; any
//     organization_id sent in the query string is ignored.
//   * Super Admin        -> every organization; organization_id is only an
//     optional narrowing filter.
//   * Department Manager -> only the department they manage (looked up from
//     their own user id, never from the request); department_id in the query
//     is ignored. Devices held by a Department Manager stay Organization-Admin-
//     only, same rule as GET /api/devices.
//   * Anyone else -> 403.
// ---------------------------------------------------------------------------
const MAP_ONLINE_SQL = "(dv.last_seen IS NOT NULL AND dv.last_seen > NOW() - INTERVAL '90 seconds')";
const MAP_HAS_LOCATION_SQL =
  "(dv.last_lat IS NOT NULL AND dv.last_lng IS NOT NULL AND dv.last_lat BETWEEN -90 AND 90 AND dv.last_lng BETWEEN -180 AND 180)";
const MAP_MAX_PAGE_SIZE = 1000;

function requireDeviceMapAccess(req, res, next) {
  if (req.user && (req.user.is_super_admin === true || req.user.role === "OrganizationAdmin" || req.user.role === "DepartmentManager")) return next();
  return res.status(403).json({ error: "You don't have permission to view the device map" });
}

router.get("/map", requireAuth, requireDeviceMapAccess, async (req, res) => {
  try {
    const isSuperAdmin = req.user.is_super_admin === true;
    const isManager = !isSuperAdmin && req.user.role === "DepartmentManager";
    const { search, status, organization_id } = req.query;
    // A Department Manager's department comes from the database, not from the request.
    const department_id = isManager ? undefined : req.query.department_id;

    const page = req.query.page === undefined ? 1 : Number(req.query.page);
    const limit = req.query.limit === undefined ? MAP_MAX_PAGE_SIZE : Number(req.query.limit);
    if (!Number.isInteger(page) || page < 1) return res.status(400).json({ error: "page must be a positive integer" });
    if (!Number.isInteger(limit) || limit < 1 || limit > MAP_MAX_PAGE_SIZE) {
      return res.status(400).json({ error: `limit must be between 1 and ${MAP_MAX_PAGE_SIZE}` });
    }
    if (status && !["all", "online", "offline"].includes(status)) {
      return res.status(400).json({ error: "status must be all, online or offline" });
    }
    if (department_id && department_id !== "unassigned" && !/^\d+$/.test(String(department_id))) {
      return res.status(400).json({ error: "department_id must be a number or 'unassigned'" });
    }

    // Scope: the organization comes from the verified token for an Organization Admin.
    let scopeOrgId = null;
    if (isSuperAdmin) {
      if (organization_id) {
        if (!/^\d+$/.test(String(organization_id))) return res.status(400).json({ error: "organization_id must be a number" });
        scopeOrgId = parseInt(organization_id, 10);
      }
    } else {
      scopeOrgId = req.user.organization_id;
      if (!scopeOrgId) return res.status(403).json({ error: "Your account is not linked to an organization" });
    }

    // Conditions shared by the summary counts and the device list.
    // Pending rows are unused enrollment tokens (no phone has enrolled yet), so they are not devices.
    const baseConditions = [
      "COALESCE(dv.status, '') <> 'pending'",
      "COALESCE(o.status, 'active') <> 'inactive'", // deleted organizations stay hidden, as everywhere else
    ];
    const params = [];
    if (scopeOrgId) {
      params.push(scopeOrgId);
      baseConditions.push(`dv.organization_id = $${params.length}`);
    }
    let managedDeptId = null;
    if (isManager) {
      managedDeptId = await getManagedDepartmentId(pool, req.user.id);
      if (managedDeptId) {
        params.push(managedDeptId);
        baseConditions.push(`COALESCE(dv.department_id, e.department_id) = $${params.length}`);
        // The device held by a Department Manager is managed by the Organization Admin only.
        baseConditions.push("NOT EXISTS (SELECT 1 FROM employees mgr_e WHERE mgr_e.device_id = dv.id AND mgr_e.role = 'DepartmentManager')");
      } else {
        baseConditions.push("1 = 0"); // not managing any department yet — nothing to show
      }
    }
    if (department_id === "unassigned") {
      baseConditions.push("COALESCE(dv.department_id, e.department_id) IS NULL");
    } else if (department_id) {
      params.push(parseInt(department_id, 10));
      baseConditions.push(`COALESCE(dv.department_id, e.department_id) = $${params.length}`);
    }
    if (search && String(search).trim()) {
      params.push(`%${String(search).trim()}%`);
      const p = `$${params.length}`;
      baseConditions.push(
        `(dv.device_name ILIKE ${p} OR dv.model ILIKE ${p} OR dv.manufacturer ILIKE ${p} OR dv.device_uid ILIKE ${p} OR dv.device_identifier ILIKE ${p} OR e.name ILIKE ${p} OR dv.employee_name ILIKE ${p})`
      );
    }

    const listConditions = [...baseConditions];
    if (status === "online") listConditions.push(MAP_ONLINE_SQL);
    else if (status === "offline") listConditions.push(`NOT ${MAP_ONLINE_SQL}`);

    // One employee per device (LATERAL ... LIMIT 1) so a device can never appear twice.
    const fromSql = `
      FROM devices dv
      JOIN organizations o ON o.id = dv.organization_id
      LEFT JOIN LATERAL (
        SELECT em.id, em.name, em.department_id
        FROM employees em WHERE em.device_id = dv.id ORDER BY em.id LIMIT 1
      ) e ON TRUE
      LEFT JOIN departments d ON d.id = COALESCE(dv.department_id, e.department_id)`;

    // Summary cards: the whole scope + search/department filters, ignoring the status filter
    // (so picking "Offline" doesn't zero the Online card) and ignoring pagination.
    const summaryResult = await pool.query(
      `SELECT COUNT(*)::int AS total,
              COUNT(*) FILTER (WHERE ${MAP_ONLINE_SQL})::int AS online,
              COUNT(*) FILTER (WHERE NOT ${MAP_ONLINE_SQL})::int AS offline,
              COUNT(*) FILTER (WHERE NOT ${MAP_HAS_LOCATION_SQL})::int AS without_location
       ${fromSql}
       WHERE ${baseConditions.join(" AND ")}`,
      params
    );
    const summary = summaryResult.rows[0];

    const matchedResult = await pool.query(
      `SELECT COUNT(*)::int AS matched ${fromSql} WHERE ${listConditions.join(" AND ")}`,
      params
    );
    const totalMatching = matchedResult.rows[0].matched;

    const listParams = [...params, limit, (page - 1) * limit];
    const devicesResult = await pool.query(
      `SELECT dv.id, dv.device_uid, dv.device_identifier, dv.model, dv.manufacturer,
              COALESCE(NULLIF(TRIM(dv.device_name), ''), CASE
                WHEN NULLIF(dv.model, '') IS NULL THEN COALESCE(NULLIF(dv.manufacturer, ''), 'Unknown device')
                WHEN dv.manufacturer IS NOT NULL AND dv.manufacturer <> '' AND dv.model ILIKE dv.manufacturer || '%' THEN dv.model
                ELSE CONCAT_WS(' ', NULLIF(dv.manufacturer, ''), dv.model)
              END) AS device_name,
              dv.organization_id, o.name AS organization_name,
              d.id AS department_id, d.name AS department_name,
              COALESCE(e.name, dv.employee_name) AS employee_name,
              dv.battery_level, dv.last_seen,
              ${MAP_ONLINE_SQL} AS is_online,
              ${MAP_HAS_LOCATION_SQL} AS has_location,
              CASE WHEN ${MAP_HAS_LOCATION_SQL} THEN dv.last_lat END AS lat,
              CASE WHEN ${MAP_HAS_LOCATION_SQL} THEN dv.last_lng END AS lng,
              CASE WHEN ${MAP_HAS_LOCATION_SQL} THEN dv.last_location_at END AS location_updated_at,
              CASE WHEN ${MAP_HAS_LOCATION_SQL} AND dv.last_location_at IS NOT NULL
                   THEN EXTRACT(EPOCH FROM (NOW() - dv.last_location_at))::bigint END AS location_age_seconds,
              CASE WHEN dv.last_seen IS NOT NULL
                   THEN EXTRACT(EPOCH FROM (NOW() - dv.last_seen))::bigint END AS last_seen_age_seconds
       ${fromSql}
       WHERE ${listConditions.join(" AND ")}
       ORDER BY dv.id
       LIMIT $${listParams.length - 1} OFFSET $${listParams.length}`,
      listParams
    );

    const devices = devicesResult.rows.map((row) => ({
      id: row.id,
      device_uid: row.device_uid,
      device_identifier: row.device_identifier,
      device_name: row.device_name,
      model: row.model,
      manufacturer: row.manufacturer,
      organization_id: row.organization_id,
      organization_name: row.organization_name,
      department_id: row.department_id,
      department_name: row.department_name,
      employee_name: row.employee_name,
      lat: row.lat,
      lng: row.lng,
      has_location: row.has_location,
      location_updated_at: row.location_updated_at,
      location_age_seconds: row.location_age_seconds === null ? null : Number(row.location_age_seconds),
      battery_level: row.battery_level,
      last_seen: row.last_seen,
      last_seen_age_seconds: row.last_seen_age_seconds === null ? null : Number(row.last_seen_age_seconds),
      is_online: row.is_online,
      status: row.is_online ? "online" : "offline",
    }));

    // Dropdown data — only on the first page, and only what this caller is allowed to see.
    let filters;
    if (page === 1) {
      const deptParams = [];
      let deptWhere = "COALESCE(o.status, 'active') <> 'inactive'";
      if (scopeOrgId) {
        deptParams.push(scopeOrgId);
        deptWhere += ` AND d.organization_id = $${deptParams.length}`;
      }
      if (isManager) {
        deptParams.push(managedDeptId || 0);
        deptWhere += ` AND d.id = $${deptParams.length}`;
      }
      const deptResult = await pool.query(
        `SELECT d.id, d.name, d.organization_id FROM departments d JOIN organizations o ON o.id = d.organization_id WHERE ${deptWhere} ORDER BY d.name`,
        deptParams
      );
      filters = { departments: deptResult.rows };
      if (isSuperAdmin) {
        const orgResult = await pool.query("SELECT id, name FROM organizations WHERE COALESCE(status, 'active') <> 'inactive' ORDER BY name");
        filters.organizations = orgResult.rows;
      }
    }

    res.json({
      generated_at: new Date().toISOString(),
      online_threshold_seconds: 90,
      summary,
      devices,
      pagination: { page, limit, total_matching: totalMatching, total_pages: Math.max(1, Math.ceil(totalMatching / limit)) },
      ...(filters ? { filters } : {}),
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/devices/:device_uid/restrictions   (dashboard — Commands tab)
// Current on/off state of each restriction the Commands tab can toggle, so
// every button shows the right action (Block camera <-> Unblock camera).
// State = the latest command for that restriction that was not failed or
// cancelled; if none was ever sent, the device's effective policy decides.
const TOGGLE_PAIRS = {
  camera: ["block_camera", "unblock_camera", "camera_blocked"],
  bluetooth: ["block_bluetooth", "unblock_bluetooth", "bluetooth_blocked"],
  wifi: ["block_wifi", "unblock_wifi", "wifi_restricted"],
  mobile_data: ["block_mobile_data", "unblock_mobile_data", "mobile_data_blocked"],
  location: ["block_location", "unblock_location", "location_services_blocked"],
  kiosk: ["enable_kiosk", "disable_kiosk", "kiosk_mode"],
  locked: ["lock", "unlock", null],
};

const POLICY_REFRESHED = new Set(["camera", "bluetooth", "wifi", "mobile_data"]);

router.get("/:device_uid/restrictions", requireAuth, async (req, res) => {
  try {
    const { device_uid } = req.params;
    const params = [device_uid];
    let orgCondition = "";
    if (!req.user.is_super_admin) {
      params.push(req.user.organization_id);
      orgCondition = "AND dv.organization_id = $2";
    }
    const found = await pool.query(
      `SELECT dv.*, COALESCE(dv.department_id, e.department_id) AS scope_department_id, e.role AS holder_role
         FROM devices dv LEFT JOIN employees e ON e.device_id = dv.id
        WHERE dv.device_uid = $1 ${orgCondition}`,
      params
    );
    const device = found.rows[0];
    if (!device) return res.status(404).json({ error: "Device not found" });
    if (req.user.role === "DepartmentManager") {
      const managedDeptId = await getManagedDepartmentId(pool, req.user.id);
      if (!managedDeptId || device.scope_department_id !== managedDeptId || device.holder_role === "DepartmentManager") {
        return res.status(404).json({ error: "Device not found" });
      }
    }

    // "refresh_policy" makes the agent re-apply camera, Bluetooth, Wi-Fi and
    // mobile data from the policy, so a refresh newer than the last toggle
    // means the policy decides those four again.
    const types = [...Object.values(TOGGLE_PAIRS).flatMap(([on, off]) => [on, off]), "refresh_policy"];
    const latest = await pool.query(
      `SELECT DISTINCT ON (command_type) command_type, issued_at, id
         FROM commands
        WHERE device_id = $1 AND command_type = ANY($2::text[]) AND status IN ('pending', 'sent', 'executed')
        ORDER BY command_type, issued_at DESC, id DESC`,
      [device.id, types]
    );
    const lastOf = {};
    latest.rows.forEach((r) => { lastOf[r.command_type] = r; });
    const newer = (a, b) => (!b || (a && (new Date(a.issued_at) > new Date(b.issued_at) || (+new Date(a.issued_at) === +new Date(b.issued_at) && a.id > b.id))));

    const effective = mergePolicies(await getDevicePolicies(pool, device.id));
    const state = {};
    for (const [key, [on, off, policyFlag]] of Object.entries(TOGGLE_PAIRS)) {
      const a = lastOf[on];
      const b = lastOf[off];
      const refresh = lastOf.refresh_policy;
      const resetByRefresh = !!(POLICY_REFRESHED.has(key) && refresh && newer(refresh, newer(a, b) ? a : b));
      if ((a || b) && !resetByRefresh) state[key] = !!newer(a, b);
      else if (key === "locked") state[key] = !!device.is_locked;
      else state[key] = !!(effective && effective[policyFlag]);
    }
    res.json({ device_uid, state });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// Conflict notices are throttled: a heartbeat arrives every 30s, the audit log needs one entry, not hundreds.
const imeiConflictLoggedAt = new Map();

// After a re-enrollment was merged into an old row, the wiped phone has none of its
// restrictions any more — send the policies assigned to that row again.
async function repushAssignedPolicies(device) {
  if (!device.fcm_token) return;
  const effective = mergePolicies(await getDevicePolicies(pool, device.id));
  for (const cmd of buildCommandsForPolicy(pushView(effective))) {
    try {
      const log = await pool.query(
        `INSERT INTO commands (device_id, command_type, status) VALUES ($1, $2, 'pending') RETURNING *`,
        [device.id, cmd.type]
      );
      await admin.messaging().send({ token: device.fcm_token, data: { command: cmd.type, command_id: String(log.rows[0].id), ...(cmd.extra || {}) } });
      await pool.query("UPDATE commands SET status = 'sent' WHERE id = $1", [log.rows[0].id]);
    } catch (e) { /* best-effort */ }
  }
}

// PATCH /api/devices/:device_uid/heartbeat   (Called periodically by the agent app)
// Keeps last_seen, battery, and status fresh so the dashboard shows live data.
router.patch("/:device_uid/heartbeat", requireDevice, async (req, res) => {
  try {
    const { device_uid } = req.params;
    const {
      battery_level,
      fcm_token,
      manufacturer,
      device_identifier,
      imei,
      ram_gb,
      storage_total_gb,
      storage_used_gb,
      network_info,
      is_rooted,
    } = req.body;

    const found = await pool.query("SELECT * FROM devices WHERE device_uid = $1", [device_uid]);
    if (found.rows.length === 0) {
      return res.status(404).json({ error: "Device not found" });
    }
    let device = found.rows[0];

    // Only a real 15-digit IMEI is stored ("Not available" etc. are ignored).
    // A new IMEI is checked against the other devices first, so the same phone
    // never ends up listed twice.
    let imeiToStore = null;
    let imeiNotice = null;
    const realImei = cleanImei(imei);
    if (realImei && realImei !== device.imei) {
      const outcome = await resolveImeiForDevice(pool, device, realImei);
      if (outcome.action === "set") {
        imeiToStore = realImei;
      } else if (outcome.action === "merged") {
        device = outcome.device;
        imeiToStore = realImei;
        await logAudit({ organizationId: device.organization_id, action: "device_re_enrolled", status: "success", req, details: `${outcome.previousUid} -> ${device.device_uid} (same IMEI, existing record reused)` });
        repushAssignedPolicies(device).catch(() => {});
      } else {
        imeiNotice = outcome.message;
        const last = imeiConflictLoggedAt.get(device_uid) || 0;
        if (Date.now() - last > 60 * 60 * 1000) {
          imeiConflictLoggedAt.set(device_uid, Date.now());
          await logAudit({ organizationId: device.organization_id, action: "device_imei_conflict", status: "failed", req, details: `${device_uid}: ${outcome.message}` });
        }
      }
    }

    const result = await pool.query(
      `UPDATE devices
       SET status = 'online',
           battery_level = $1,
           fcm_token = COALESCE($2, fcm_token),
           manufacturer = COALESCE($3, manufacturer),
           device_identifier = COALESCE($4, device_identifier),
           imei = COALESCE($5, imei),
           ram_gb = COALESCE($6, ram_gb),
           storage_total_gb = COALESCE($7, storage_total_gb),
           storage_used_gb = COALESCE($8, storage_used_gb),
           network_info = COALESCE($9, network_info),
           is_rooted = COALESCE($10, is_rooted),
           last_seen = NOW()
       WHERE id = $11 RETURNING *`,
      [battery_level, fcm_token, manufacturer, device_identifier, imeiToStore, ram_gb, storage_total_gb, storage_used_gb, network_info, is_rooted, device.id]
    );

    const { device_token_hash, ...safeDevice } = result.rows[0];
    res.json({ message: "Heartbeat received", device: safeDevice, ...(imeiNotice ? { imei_conflict: imeiNotice } : {}) });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/devices/:device_uid/current-policy   (Called by the Android agent)
// Returns the most recently assigned policy's flags, so the device can
// re-apply everything when it receives a "refresh_policy" command.
router.get("/:device_uid/current-policy", requireDevice, async (req, res) => {
  try {
    const { device_uid } = req.params;
    // Merged result of ALL policies assigned to the device (not just the latest).
    const policy = await getEffectivePolicyByUid(pool, device_uid);
    res.json({ policy: policy || null });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/devices/:device_uid/assigned-policy   (Dashboard-facing, admin auth)
// Device Details -> "Currently assigned policy": every policy assigned to the
// device right now. `policies` = the ACTIVE ones (newest first); `disabled` =
// still assigned but the policy itself is disabled (no effect until enabled).
// Reads the same source as /policy-history, so the two always agree.
// (/current-policy above is for the Android agent only and needs the device token.)
router.get("/:device_uid/assigned-policy", requireAuth, async (req, res) => {
  try {
    const device = await findDeviceForUser(pool, req.user, req.params.device_uid);
    if (!device) return res.status(404).json({ error: "Device not found" });

    const assigned = await getCurrentAssignments(pool, device.id);
    const active = assigned.filter((p) => p.is_active);
    res.json({ policies: active, disabled: assigned.filter((p) => !p.is_active), policy: active[0] || null });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/devices/:device_uid/policy-history   (Dashboard-facing, admin auth)
// Complete audit log of every policy assigned to / unassigned from the device,
// newest first. Each entry has action ("assigned" | "unassigned") and state
// ("active" | "disabled" | "replaced" | "unassigned") — "active" entries are
// exactly the policies /assigned-policy returns.
router.get("/:device_uid/policy-history", requireAuth, async (req, res) => {
  try {
    const device = await findDeviceForUser(pool, req.user, req.params.device_uid);
    if (!device) return res.status(404).json({ error: "Device not found" });

    res.json({ history: await getAssignmentHistory(pool, device.id) });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// POST /api/devices/:device_uid/apps   (Called by the Android agent)
// Body: { apps: [{ package_name, app_name }, ...] }
// Device reports its installed apps here whenever it receives a
// "list_apps" command. We upsert so re-runs just refresh the list.
router.post("/:device_uid/apps", requireDevice, async (req, res) => {
  try {
    const { device_uid } = req.params;
    const { apps } = req.body;
    if (!Array.isArray(apps)) {
      return res.status(400).json({ error: "apps must be an array" });
    }

    const deviceResult = await pool.query("SELECT id FROM devices WHERE device_uid = $1", [device_uid]);
    const device = deviceResult.rows[0];
    if (!device) {
      return res.status(404).json({ error: "Device not found" });
    }

    for (const app of apps) {
      await pool.query(
        `INSERT INTO device_apps (device_id, package_name, app_name, status)
         VALUES ($1, $2, $3, COALESCE($4, 'allowed'))
         ON CONFLICT (device_id, package_name)
         DO UPDATE SET app_name = EXCLUDED.app_name,
                       status = COALESCE($4, device_apps.status),
                       updated_at = NOW()`,
        [device.id, app.package_name, app.app_name || null,
         typeof app.blocked === "boolean" ? (app.blocked ? "blocked" : "allowed") : null]
      );
    }

    // The device's report is the source of truth for what's currently
    // installed — remove any stored app that's no longer in this list
    // (e.g. it was uninstalled since the last report).
    const currentPackageNames = apps.map((a) => a.package_name);
    if (currentPackageNames.length > 0) {
      await pool.query(
        `DELETE FROM device_apps WHERE device_id = $1 AND package_name != ALL($2::text[]) AND status IS DISTINCT FROM 'blocked'`,
        [device.id, currentPackageNames]
      );
    }

    res.json({ message: "App list updated", count: apps.length });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/devices/:device_uid/apps   (Admin only)
router.get("/:device_uid/apps", requireAuth, async (req, res) => {
  try {
    const { device_uid } = req.params;
    const result = await pool.query(
      `SELECT da.* FROM device_apps da
       JOIN devices d ON da.device_id = d.id
       WHERE d.device_uid = $1 AND d.organization_id = $2
       ORDER BY da.app_name ASC`,
      [device_uid, req.user.organization_id]
    );
    // protected: "system" (CyberNest Agent) | "template" (Policy Template app) | null —
    // protected apps can't be blocked or uninstalled (enforced in /api/commands/send).
    const protectedPkgs = await getProtectedPackages(pool, req.user.organization_id);
    res.json(result.rows.map((row) => ({ ...row, protected: protectedPkgs.get(row.package_name) || null })));
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// DELETE /api/devices/:device_uid/apps/:package_name   (Called by the Android agent)
// Sent after an app was uninstalled from the device, so it stops showing as
// installed and can be installed again later.
router.delete("/:device_uid/apps/:package_name", requireDevice, async (req, res) => {
  try {
    const { device_uid, package_name } = req.params;
    const deviceResult = await pool.query("SELECT id, organization_id FROM devices WHERE device_uid = $1", [device_uid]);
    const device = deviceResult.rows[0];
    if (!device) return res.status(404).json({ error: "Device not found" });

    await pool.query("DELETE FROM device_apps WHERE device_id = $1 AND package_name = $2", [device.id, package_name]);
    await pool.query(
      `DELETE FROM app_installs WHERE device_id = $1 AND app_package_id IN (
         SELECT id FROM app_packages WHERE organization_id = $2 AND package_name = $3)`,
      [device.id, device.organization_id, package_name]
    );
    res.json({ message: "App removed from device" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// PATCH /api/devices/:device_uid/apps/:package_name/status   (Called by the Android agent)
// Keeps the stored status in sync after a block/unblock command runs.
// Upserts rather than plain UPDATE — an admin can block an app from the
// catalog before the device has ever reported it via list_apps, and a
// plain UPDATE would silently affect 0 rows in that case.
router.patch("/:device_uid/apps/:package_name/status", requireDevice, async (req, res) => {
  try {
    const { device_uid, package_name } = req.params;
    const { status } = req.body;
    if (!["allowed", "blocked"].includes(status)) return res.status(400).json({ error: "status must be allowed or blocked" });

    const deviceResult = await pool.query("SELECT id FROM devices WHERE device_uid = $1", [device_uid]);
    const device = deviceResult.rows[0];
    if (!device) return res.status(404).json({ error: "Device not found" });

    await pool.query(
      `INSERT INTO device_apps (device_id, package_name, status)
       VALUES ($1, $2, $3)
       ON CONFLICT (device_id, package_name)
       DO UPDATE SET status = EXCLUDED.status, updated_at = NOW()`,
      [device.id, package_name, status]
    );

    res.json({ message: "Status updated" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// DELETE /api/devices/:device_uid/policy[?policy_id=N]
// Unassign + reverse for THIS device only. With policy_id only that policy is
// removed (rules another assigned policy still needs stay on); without it every
// policy on the device is removed. Each removal is written to the assignment history.
router.delete("/:device_uid/policy", requireAuth, blockSuperAdmin, async (req, res) => {
  try {
    const { device_uid } = req.params;
    const orgId = req.user.organization_id;
    const onlyPolicyId = req.query.policy_id ? String(req.query.policy_id) : null;

    const deviceResult = await pool.query("SELECT * FROM devices WHERE device_uid = $1 AND organization_id = $2", [device_uid, orgId]);
    const device = deviceResult.rows[0];
    if (!device) return res.status(404).json({ error: "Selected device does not exist" });

    const allPolicies = await getDevicePolicies(pool, device.id); // active ones, oldest first
    let removedNames;
    if (onlyPolicyId) {
      const target = (await pool.query(
        `SELECT p.name FROM device_policies dp JOIN policies p ON p.id = dp.policy_id
          WHERE dp.device_id = $1 AND dp.policy_id::text = $2 LIMIT 1`,
        [device.id, onlyPolicyId]
      )).rows[0];
      if (!target) return res.status(404).json({ error: "That policy is not assigned to this device" });
      removedNames = [target.name];
    } else {
      removedNames = (await getCurrentAssignments(pool, device.id)).map((p) => p.name);
    }
    const remaining = onlyPolicyId ? allPolicies.filter((p) => String(p.id) !== onlyPolicyId) : [];

    if (allPolicies.length && device.fcm_token) {
      const commands = [
        ...buildUnblockDiff(mergePolicies(allPolicies), mergePolicies(remaining)),
        ...(remaining.length ? buildCommandsForPolicy(pushView(mergePolicies(remaining))) : []),
      ];

      for (const cmd of commands) {
        const cmdLog = await pool.query(
          `INSERT INTO commands (device_id, command_type, issued_by, status) VALUES ($1, $2, $3, 'pending') RETURNING *`,
          [device.id, cmd.type, req.user.id]
        );
        try {
          await admin.messaging().send({ token: device.fcm_token, data: { command: cmd.type, command_id: String(cmdLog.rows[0].id), ...(cmd.extra || {}) } });
          await pool.query("UPDATE commands SET status = 'sent' WHERE id = $1", [cmdLog.rows[0].id]);
        } catch (e) {
          await pool.query("UPDATE commands SET status = 'failed', error_message = $1 WHERE id = $2", [e.message, cmdLog.rows[0].id]);
        }
      }
    }

    await recordUnassignAll(pool, { deviceId: device.id, policyIds: onlyPolicyId ? [onlyPolicyId] : null, userId: req.user.id, source: "device" });
    if (onlyPolicyId) {
      await pool.query("DELETE FROM device_policies WHERE device_id = $1 AND policy_id::text = $2", [device.id, onlyPolicyId]);
    } else {
      await pool.query("DELETE FROM device_policies WHERE device_id = $1", [device.id]);
    }

    await logAudit({ userId: req.user.id, organizationId: orgId, action: "device_policy_unassigned", status: "success", req, details: `${removedNames.join(", ") || "none"} -> ${deviceLabel(device)}`, deviceId: device.id });
    res.json({ message: removedNames.length ? `Policy "${removedNames.join(", ")}" reversed and unassigned` : "No policy was assigned to this device" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// PATCH /api/devices/:device_uid/assign   (SRS-007 FR-09)
// Assigns this device to an employee — the reciprocal of the Employees
// module's "assign device to employee" action.
router.patch("/:device_uid/assign", requireAuth, requireRole("OrganizationAdmin", "DepartmentManager"), async (req, res) => {
  try {
    const { device_uid } = req.params;
    const { employee_id } = req.body;
    if (!employee_id) return res.status(400).json({ error: "employee_id is required" });

    const orgId = req.user.is_super_admin ? req.body.organization_id || req.user.organization_id : req.user.organization_id;

    const deviceResult = await pool.query("SELECT * FROM devices WHERE device_uid = $1 AND organization_id = $2", [device_uid, orgId]);
    const device = deviceResult.rows[0];
    if (!device) return res.status(404).json({ error: "Selected device does not exist" });

    const empResult = await pool.query(
      `SELECT e.* FROM employees e JOIN departments d ON e.department_id = d.id WHERE e.id = $1 AND d.organization_id = $2`,
      [employee_id, orgId]
    );
    const employee = empResult.rows[0];
    if (!employee) return res.status(400).json({ error: "Assigned employee must belong to the same organization" });
    if (employee.status === "suspended") return res.status(409).json({ error: "Cannot assign a device to a suspended employee" });

    // A Department Manager may only link a device to an employee
    // within the department they manage.
    if (req.user.role === "DepartmentManager") {
      const managedDeptId = await getManagedDepartmentId(pool, req.user.id);
      if (!managedDeptId || employee.department_id !== managedDeptId) {
        return res.status(403).json({ error: "You can only assign devices to employees in your own department" });
      }
    }

    // BR-02: one device can be assigned to only one employee at a time
    const alreadyAssigned = await pool.query("SELECT id FROM employees WHERE device_id = $1 AND id != $2", [device.id, employee_id]);
    if (alreadyAssigned.rows.length > 0) {
      return res.status(409).json({ error: "This device is already assigned to another employee" });
    }

    await pool.query("UPDATE employees SET device_id = $1 WHERE id = $2", [device.id, employee_id]);
    // Keeps the device's own department_id in sync with whoever it's
    // now assigned to — the authoritative field going forward for
    // department-scoping, rather than only resolving it indirectly
    // through the employee link every time.
    await pool.query("UPDATE devices SET department_id = $1, employee_name = $2 WHERE id = $3", [employee.department_id, employee.name, device.id]);
    await logAudit({ userId: req.user.id, organizationId: orgId, action: "device_assigned", status: "success", req, details: `${deviceLabel(device)} -> employee ${employee_id}`, deviceId: device.id });

    res.json({ message: "Device assigned" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// PATCH /api/devices/:device_uid/unassign   (SRS-007 FR-10)
router.patch("/:device_uid/unassign", requireAuth, blockSuperAdmin, async (req, res) => {
  try {
    const { device_uid } = req.params;
    const orgId = req.user.organization_id;

    const deviceResult = await pool.query("SELECT * FROM devices WHERE device_uid = $1 AND organization_id = $2", [device_uid, orgId]);
    const device = deviceResult.rows[0];
    if (!device) return res.status(404).json({ error: "Selected device does not exist" });

    await pool.query("UPDATE employees SET device_id = NULL WHERE device_id = $1", [device.id]);
    await pool.query("UPDATE devices SET employee_name = NULL WHERE id = $1", [device.id]);
    await logAudit({ userId: req.user.id, organizationId: orgId, action: "device_unassigned", status: "success", req, details: deviceLabel(device), deviceId: device.id });

    res.json({ message: "Device unassigned" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// DELETE /api/devices/:device_uid   (SRS-007 FR-11) — unenroll / remove device
// BR-05: removed devices lose all policy associations.
router.delete("/:device_uid", requireAuth, blockSuperAdmin, async (req, res) => {
  try {
    const { device_uid } = req.params;
    const orgId = req.user.organization_id;

    const deviceResult = await pool.query("SELECT * FROM devices WHERE device_uid = $1 AND organization_id = $2", [device_uid, orgId]);
    const device = deviceResult.rows[0];
    if (!device) return res.status(404).json({ error: "Selected device does not exist" });

    await pool.query("UPDATE employees SET device_id = NULL WHERE device_id = $1", [device.id]);
    await pool.query("DELETE FROM device_policies WHERE device_id = $1", [device.id]);
    await pool.query("DELETE FROM device_apps WHERE device_id = $1", [device.id]);
    await pool.query("DELETE FROM commands WHERE device_id = $1", [device.id]);
    // Its pre-approved company device becomes available again (QR dropdown).
    // The trg_devices_release_pre_approved trigger does the same for any other delete path.
    await pool.query(
      "UPDATE pre_approved_devices SET status = 'available', enrolled_device_id = NULL, enrolled_at = NULL WHERE enrolled_device_id = $1",
      [device.id]
    );
    await pool.query("DELETE FROM devices WHERE id = $1", [device.id]);

    await logAudit({ userId: req.user.id, organizationId: orgId, action: "device_removed", status: "success", req, details: deviceLabel(device) });

    res.json({ message: "Device removed" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// POST /api/devices/:device_uid/geofence   (Admin only)
// Body: { lat, lng, radius_meters }. Circular geofence only — Android's
// native GeofencingClient supports circles directly (efficient,
// OS-managed monitoring); a rectangular/2-point boundary would need
// the app to manually poll GPS on its own, which is far less
// battery-friendly and wasn't worth it for what this adds.
router.post("/:device_uid/geofence", requireAuth, blockSuperAdmin, async (req, res) => {
  try {
    const { device_uid } = req.params;
    const { lat, lng } = req.body;
    if (lat == null || lng == null || !req.body.radius_meters) {
      return res.status(400).json({ error: "lat, lng, and radius_meters are required" });
    }
    // Small radii (15-50m) are allowed on purpose so geofence alerts can be
    // demonstrated without walking 100m+; accuracy below ~100m depends on
    // GPS/Wi-Fi (the dashboard shows a warning).
    const latNum = Number(lat), lngNum = Number(lng), radiusNum = Number(req.body.radius_meters);
    if (!Number.isFinite(latNum) || latNum < -90 || latNum > 90) return res.status(400).json({ error: "Latitude must be between -90 and 90" });
    if (!Number.isFinite(lngNum) || lngNum < -180 || lngNum > 180) return res.status(400).json({ error: "Longitude must be between -180 and 180" });
    if (!Number.isFinite(radiusNum) || radiusNum < 1 || radiusNum > 100000) return res.status(400).json({ error: "Radius must be between 1 and 100000 meters" });
    const radius_meters = Math.round(radiusNum);

    const deviceResult = await pool.query("SELECT * FROM devices WHERE device_uid = $1 AND organization_id = $2", [device_uid, req.user.organization_id]);
    const device = deviceResult.rows[0];
    if (!device) return res.status(404).json({ error: "Device not found" });

    await pool.query(
      "UPDATE devices SET geofence_lat = $1, geofence_lng = $2, geofence_radius_meters = $3, geofence_enabled = TRUE WHERE id = $4",
      [lat, lng, radius_meters, device.id]
    );

    if (device.fcm_token) {
      try {
        await admin.messaging().send({
          token: device.fcm_token,
          data: { command: "set_geofence", lat: String(lat), lng: String(lng), radius_meters: String(radius_meters) },
        });
      } catch (err) {
        // Geofence is saved either way — device will pick it up on its
        // next policy/heartbeat cycle even if this specific push failed.
      }
    }

    await logAudit({ userId: req.user.id, organizationId: req.user.organization_id, action: "geofence_set", status: "success", req, details: `${deviceLabel(device)} — ${radius_meters}m radius`, deviceId: device.id });
    res.json({ message: "Geofence saved" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// DELETE /api/devices/:device_uid/geofence   (Admin only)
router.delete("/:device_uid/geofence", requireAuth, blockSuperAdmin, async (req, res) => {
  try {
    const { device_uid } = req.params;
    const deviceResult = await pool.query("SELECT * FROM devices WHERE device_uid = $1 AND organization_id = $2", [device_uid, req.user.organization_id]);
    const device = deviceResult.rows[0];
    if (!device) return res.status(404).json({ error: "Device not found" });

    await pool.query("UPDATE devices SET geofence_enabled = FALSE WHERE id = $1", [device.id]);

    if (device.fcm_token) {
      try {
        await admin.messaging().send({ token: device.fcm_token, data: { command: "clear_geofence" } });
      } catch (err) {
        // Same as above — state is saved regardless of push success.
      }
    }

    await logAudit({ userId: req.user.id, organizationId: req.user.organization_id, action: "geofence_removed", status: "success", req, details: deviceLabel(device), deviceId: device.id });
    res.json({ message: "Geofence removed" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/devices/:device_uid/geofence-alerts   (Admin only) — history
router.get("/:device_uid/geofence-alerts", requireAuth, async (req, res) => {
  try {
    const { device_uid } = req.params;
    const deviceResult = await pool.query("SELECT id FROM devices WHERE device_uid = $1 AND organization_id = $2", [device_uid, req.user.organization_id]);
    const device = deviceResult.rows[0];
    if (!device) return res.status(404).json({ error: "Device not found" });

    const result = await pool.query(
      "SELECT lat, lng, triggered_at FROM geofence_alerts WHERE device_id = $1 ORDER BY triggered_at DESC LIMIT 50",
      [device.id]
    );
    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

module.exports = router;
