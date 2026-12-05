// Device display name — the name assigned to the device through
// Pre-Approved Devices (devices.device_name) is the primary human-readable
// device identifier everywhere. Legacy devices enrolled without a
// pre-approved record have no name; they fall back to the hardware model,
// then to the device_uid.

function clean(value) {
  return value === undefined || value === null ? "" : String(value).trim();
}

// Display label for a device row ({ device_name, model, device_uid }).
function deviceLabel(device) {
  if (!device) return "Unknown device";
  return clean(device.device_name) || clean(device.model) || clean(device.device_uid) || "Unknown device";
}

// Same rule in SQL, for a devices table alias (e.g. "dv", "d").
function deviceNameSql(alias) {
  return `COALESCE(NULLIF(TRIM(${alias}.device_name), ''), NULLIF(TRIM(${alias}.model), ''), ${alias}.device_uid)`;
}

// device_uid values are 16 lowercase hex characters (crypto.randomBytes(8)).
const DEVICE_UID_RE = /\b[0-9a-f]{16}\b/g;

// Replaces device_uids written into free-text fields (audit log details,
// device requests) with the device's assigned name. Only devices that have a
// device_name are replaced, so legacy text stays as it was. Never throws.
async function replaceDeviceUidsWithNames(pool, rows, { field = "details", organizationId = null } = {}) {
  try {
    const uids = new Set();
    rows.forEach((row) => {
      const text = row && row[field];
      if (typeof text === "string") (text.match(DEVICE_UID_RE) || []).forEach((uid) => uids.add(uid));
    });
    if (uids.size === 0) return rows;

    const params = [[...uids]];
    let sql = "SELECT device_uid, device_name FROM devices WHERE device_uid = ANY($1::text[]) AND NULLIF(TRIM(device_name), '') IS NOT NULL";
    if (organizationId) {
      params.push(organizationId);
      sql += " AND organization_id = $2";
    }
    const result = await pool.query(sql, params);
    if (result.rows.length === 0) return rows;
    const names = new Map(result.rows.map((r) => [r.device_uid, r.device_name.trim()]));

    rows.forEach((row) => {
      const text = row && row[field];
      if (typeof text === "string") {
        row[field] = text.replace(DEVICE_UID_RE, (uid) => names.get(uid) || uid);
      }
    });
  } catch (err) {
    console.error("Device name lookup failed:", err.message);
  }
  return rows;
}

module.exports = { deviceLabel, deviceNameSql, replaceDeviceUidsWithNames };
