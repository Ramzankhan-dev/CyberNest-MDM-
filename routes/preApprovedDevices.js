const express = require("express");
const pool = require("../config/db");
const requireAuth = require("../middleware/auth");
const requireRole = require("../middleware/roles");
const { blockSuperAdmin } = require("../middleware/roles");
const logAudit = require("../utils/auditLog");
const { validateEntry, parseCsv } = require("../utils/preApprovedDevices");

// Pre-approved (company-owned) devices — Organization Admin only.
// Super Admin and Department Manager get 403 on every route.
const router = express.Router();
router.use(requireAuth, blockSuperAdmin, requireRole("OrganizationAdmin"));

const MAX_CSV_ROWS = 1000;
const NAME_EXISTS = "This name already exists";

// Device Name is unique inside the organization (case-insensitive, trimmed).
// Also checked against enrolled devices that keep a name after their
// pre-approved record was deleted.
async function nameExists(orgId, deviceName) {
  const r = await pool.query(
    `SELECT 1 FROM pre_approved_devices WHERE org_id = $1 AND LOWER(TRIM(device_name)) = LOWER(TRIM($2))
     UNION ALL
     SELECT 1 FROM devices WHERE organization_id = $1 AND pre_approved_device_id IS NULL
       AND LOWER(TRIM(device_name)) = LOWER(TRIM($2))
     LIMIT 1`,
    [orgId, deviceName]
  );
  return r.rows.length > 0;
}

// Message for a unique-index violation on insert.
function uniqueViolationMessage(err) {
  if (err && err.constraint === "uq_pre_approved_devices_name") return NAME_EXISTS;
  return "This Serial Number or IMEI is already registered";
}

// Duplicate check inside the organization (serial is case-insensitive).
async function findDuplicate(orgId, { serial_number, imei }) {
  const r = await pool.query(
    `SELECT device_name, serial_number, imei FROM pre_approved_devices
     WHERE org_id = $1 AND (UPPER(serial_number) = UPPER($2) OR ($3::text IS NOT NULL AND imei = $3))
     LIMIT 1`,
    [orgId, serial_number, imei]
  );
  const dup = r.rows[0];
  if (!dup) return null;
  if (dup.serial_number.toUpperCase() === serial_number.toUpperCase()) {
    return `Serial Number ${serial_number} is already registered (${dup.device_name})`;
  }
  return `IMEI ${imei} is already registered (${dup.device_name})`;
}

// GET /api/pre-approved-devices?status=available|enrolled&search=
router.get("/", async (req, res) => {
  try {
    const params = [req.user.organization_id];
    const conditions = ["p.org_id = $1"];
    if (req.query.status === "available" || req.query.status === "enrolled") {
      params.push(req.query.status);
      conditions.push(`p.status = $${params.length}`);
    }
    if (req.query.search) {
      params.push(`%${String(req.query.search).slice(0, 100)}%`);
      conditions.push(`(p.device_name ILIKE $${params.length} OR p.serial_number ILIKE $${params.length} OR p.imei ILIKE $${params.length})`);
    }
    const result = await pool.query(
      `SELECT p.id, p.device_name, p.serial_number, p.imei, p.status, p.enrolled_device_id, p.enrolled_at, p.created_at,
              d.device_uid AS enrolled_device_uid, d.model AS enrolled_device_model,
              (SELECT COUNT(*) FROM devices t WHERE t.pre_approved_device_id = p.id AND t.fcm_token IS NULL
                 AND (t.token_expires_at IS NULL OR t.token_expires_at > NOW()))::int AS pending_qr_count
       FROM pre_approved_devices p
       LEFT JOIN devices d ON d.id = p.enrolled_device_id
       WHERE ${conditions.join(" AND ")}
       ORDER BY p.status, p.device_name`,
      params
    );
    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// POST /api/pre-approved-devices   { device_name, serial_number, imei? }
router.post("/", async (req, res) => {
  try {
    const { values, error } = validateEntry(req.body || {});
    if (error) return res.status(400).json({ error });
    const orgId = req.user.organization_id;

    if (await nameExists(orgId, values.device_name)) return res.status(409).json({ error: NAME_EXISTS });
    const dup = await findDuplicate(orgId, values);
    if (dup) return res.status(409).json({ error: dup });

    const result = await pool.query(
      `INSERT INTO pre_approved_devices (org_id, device_name, serial_number, imei, status, created_by)
       VALUES ($1, $2, $3, $4, 'available', $5) RETURNING *`,
      [orgId, values.device_name, values.serial_number, values.imei, req.user.id]
    );
    await logAudit({ userId: req.user.id, organizationId: orgId, action: "pre_approved_device_added", status: "success", req, details: values.device_name });
    res.status(201).json({ message: `${values.device_name} added`, device: result.rows[0] });
  } catch (err) {
    if (err.code === "23505") return res.status(409).json({ error: uniqueViolationMessage(err) });
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// Rows sent by the dashboard after reading an Excel file (.xlsx / .xls):
// an array of rows, each an array of cell values. Returns null if malformed.
function normalizeSheetRows(rows) {
  if (!Array.isArray(rows)) return null;
  const out = [];
  for (const row of rows) {
    if (!Array.isArray(row) || row.length > 50) return null;
    out.push(row.map((cell) => (cell === null || cell === undefined ? "" : String(cell))));
  }
  return out.filter((r) => r.some((v) => v.trim() !== ""));
}

// POST /api/pre-approved-devices/import
//   { csv: "device_name,serial_number,imei\n..." }          (.csv file)
//   { rows: [["device_name","serial_number","imei"], ...] }   (.xlsx / .xls file, read by the dashboard)
// Valid rows are imported; every rejected row is reported with its line number.
router.post("/import", async (req, res) => {
  try {
    const body = req.body || {};
    let rows;
    if (body.rows !== undefined) {
      rows = normalizeSheetRows(body.rows);
      if (!rows) return res.status(400).json({ error: "Could not read the spreadsheet rows" });
    } else {
      rows = parseCsv(body.csv || "");
    }
    if (rows.length === 0) return res.status(400).json({ error: "The file is empty" });

    const header = rows[0].map((h) => String(h).trim().toLowerCase());
    const col = { device_name: header.indexOf("device_name"), serial_number: header.indexOf("serial_number"), imei: header.indexOf("imei") };
    if (col.device_name < 0 || col.serial_number < 0) {
      return res.status(400).json({ error: "The first row must be the header: device_name,serial_number,imei (missing column: " +
        [col.device_name < 0 ? "device_name" : null, col.serial_number < 0 ? "serial_number" : null].filter(Boolean).join(", ") + ")" });
    }
    const dataRows = rows.slice(1);
    if (dataRows.length === 0) return res.status(400).json({ error: "The file has no device rows" });
    if (dataRows.length > MAX_CSV_ROWS) return res.status(400).json({ error: `At most ${MAX_CSV_ROWS} devices per file` });

    const orgId = req.user.organization_id;
    const seenNames = new Map();
    const seenSerials = new Map();
    const seenImeis = new Map();
    const results = [];
    let imported = 0;

    for (let i = 0; i < dataRows.length; i++) {
      const r = dataRows[i];
      const line = i + 2; // header is line 1
      const entry = {
        device_name: r[col.device_name],
        serial_number: r[col.serial_number],
        imei: col.imei >= 0 ? r[col.imei] : "",
      };
      const label = String(entry.device_name || "").trim() || "(no name)";
      const { values, error } = validateEntry(entry);
      if (error) { results.push({ line, device_name: label, status: "error", message: error }); continue; }

      const nameKey = values.device_name.toLowerCase();
      if (seenNames.has(nameKey)) {
        results.push({ line, device_name: label, status: "error", message: `Duplicate Device Name — same as line ${seenNames.get(nameKey)}` });
        continue;
      }
      const serialKey = values.serial_number.toUpperCase();
      if (seenSerials.has(serialKey)) {
        results.push({ line, device_name: label, status: "error", message: `Duplicate Serial Number — same as line ${seenSerials.get(serialKey)}` });
        continue;
      }
      if (values.imei && seenImeis.has(values.imei)) {
        results.push({ line, device_name: label, status: "error", message: `Duplicate IMEI — same as line ${seenImeis.get(values.imei)}` });
        continue;
      }
      seenNames.set(nameKey, line);
      seenSerials.set(serialKey, line);
      if (values.imei) seenImeis.set(values.imei, line);

      if (await nameExists(orgId, values.device_name)) {
        results.push({ line, device_name: label, status: "error", message: NAME_EXISTS });
        continue;
      }
      const dup = await findDuplicate(orgId, values);
      if (dup) { results.push({ line, device_name: label, status: "error", message: dup }); continue; }

      try {
        await pool.query(
          `INSERT INTO pre_approved_devices (org_id, device_name, serial_number, imei, status, created_by)
           VALUES ($1, $2, $3, $4, 'available', $5)`,
          [orgId, values.device_name, values.serial_number, values.imei, req.user.id]
        );
        imported++;
        results.push({ line, device_name: values.device_name, status: "imported", message: "Imported" });
      } catch (insertErr) {
        if (insertErr.code !== "23505") throw insertErr;
        results.push({ line, device_name: label, status: "error", message: uniqueViolationMessage(insertErr) });
      }
    }

    const failed = results.length - imported;
    await logAudit({ userId: req.user.id, organizationId: orgId, action: "pre_approved_devices_imported", status: "success", req, details: `${imported} imported, ${failed} rejected` });
    res.json({
      message: `${imported} device${imported === 1 ? "" : "s"} imported${failed ? `, ${failed} row${failed === 1 ? "" : "s"} rejected` : ""}`,
      imported,
      failed,
      results,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// DELETE /api/pre-approved-devices/:id
// Unused QR codes bound to it are deleted too, so they can't enroll a phone
// without the hardware check. An already enrolled phone stays enrolled.
router.delete("/:id", async (req, res) => {
  const client = await pool.connect();
  try {
    if (!/^\d+$/.test(String(req.params.id))) return res.status(404).json({ error: "Pre-approved device not found" });
    const orgId = req.user.organization_id;
    const found = await client.query("SELECT * FROM pre_approved_devices WHERE id = $1 AND org_id = $2", [req.params.id, orgId]);
    const record = found.rows[0];
    if (!record) return res.status(404).json({ error: "Pre-approved device not found" });

    await client.query("BEGIN");
    const tokens = await client.query(
      `DELETE FROM devices WHERE pre_approved_device_id = $1 AND organization_id = $2
         AND fcm_token IS NULL AND device_token_hash IS NULL RETURNING id`,
      [record.id, orgId]
    );
    await client.query("DELETE FROM pre_approved_devices WHERE id = $1", [record.id]);
    await client.query("COMMIT");

    await logAudit({ userId: req.user.id, organizationId: orgId, action: "pre_approved_device_deleted", status: "success", req, details: `${record.device_name} (${tokens.rowCount} unused QR code(s) removed)` });
    res.json({ message: `${record.device_name} deleted`, qr_codes_removed: tokens.rowCount });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    console.error(err);
    res.status(500).json({ error: "Server error" });
  } finally {
    client.release();
  }
});

module.exports = router;
