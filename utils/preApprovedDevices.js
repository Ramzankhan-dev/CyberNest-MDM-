// Pre-approved (company-owned) devices: validation, CSV parsing and the
// hardware check run when a QR bound to one of them is scanned.

const { cleanImei } = require("./imei");

const HARDWARE_MISMATCH = "Device hardware verification failed: Serial Number or IMEI does not match the assigned device";
const SERIAL_UNREADABLE = "Device hardware verification failed: this phone did not report its Serial Number. The CyberNest Agent must be set as Device Owner (and allowed to read phone info) before enrolling a company device.";

// Values Android returns when the real serial can't be read.
const PLACEHOLDER_SERIALS = new Set(["", "UNKNOWN", "NULL", "0", "NOT AVAILABLE", "PERMISSION NOT GRANTED"]);

function normalizeSerial(value) {
  if (value === undefined || value === null) return null;
  const s = String(value).trim().toUpperCase();
  return PLACEHOLDER_SERIALS.has(s) ? null : s;
}

function cleanDeviceName(value) {
  if (value === undefined || value === null) return "";
  return String(value).trim().replace(/\s+/g, " ");
}

// Validates one entry (manual form or CSV row). Returns { values } or { error }.
function validateEntry({ device_name, serial_number, imei }) {
  const name = cleanDeviceName(device_name);
  if (!name) return { error: "Device Name is required" };
  if (name.length > 100) return { error: "Device Name must be at most 100 characters" };

  const serialRaw = serial_number === undefined || serial_number === null ? "" : String(serial_number).trim();
  if (!serialRaw) return { error: "Serial Number is required" };
  if (!/^[A-Za-z0-9._-]{3,64}$/.test(serialRaw)) {
    return { error: "Serial Number must be 3-64 characters: letters, digits, '.', '-' or '_'" };
  }
  if (!normalizeSerial(serialRaw)) return { error: "Serial Number is not a real serial number" };

  const imeiRaw = imei === undefined || imei === null ? "" : String(imei).trim();
  let imeiValue = null;
  if (imeiRaw) {
    imeiValue = cleanImei(imeiRaw);
    if (!imeiValue) return { error: "IMEI must be a valid 15-digit IMEI (or left empty)" };
  }
  return { values: { device_name: name, serial_number: serialRaw, imei: imeiValue } };
}

// Minimal RFC-4180 CSV parser (quoted fields, "" escapes, CRLF/LF, BOM).
function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;
  const s = String(text || "").replace(/^﻿/, "");
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inQuotes) {
      if (c === '"') {
        if (s[i + 1] === '"') { field += '"'; i++; } else inQuotes = false;
      } else field += c;
    } else if (c === '"') inQuotes = true;
    else if (c === ",") { row.push(field); field = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && s[i + 1] === "\n") i++;
      row.push(field); rows.push(row); row = []; field = "";
    } else field += c;
  }
  if (field !== "" || row.length > 0) { row.push(field); rows.push(row); }
  return rows.filter((r) => r.some((v) => String(v).trim() !== ""));
}

// Checks the scanning phone against the pre-approved record.
// hw = { serial_number, imei1, imei2 } as reported by the agent.
// Returns null when it matches, otherwise the error message.
function verifyHardware(record, hw) {
  const reported = normalizeSerial(hw && hw.serial_number);
  if (!reported) return SERIAL_UNREADABLE;
  if (reported !== normalizeSerial(record.serial_number)) return HARDWARE_MISMATCH;
  if (record.imei) {
    const imeis = [cleanImei(hw.imei1), cleanImei(hw.imei2), cleanImei(hw.imei)].filter(Boolean);
    if (!imeis.includes(record.imei)) return HARDWARE_MISMATCH;
  }
  return null;
}

module.exports = { validateEntry, parseCsv, verifyHardware, normalizeSerial, HARDWARE_MISMATCH };

// Loads the pre-approved record bound to an enrollment token and checks the
// scanning phone against it. Returns { record } or { status, error }.
// requireHardware=false (validate step of an old agent build that sends no
// hardware info) only checks that the record is still available.
async function checkPreApprovedForToken(pool, tokenDevice, hw, { requireHardware = true } = {}) {
  const r = await pool.query("SELECT * FROM pre_approved_devices WHERE id = $1 AND org_id = $2", [tokenDevice.pre_approved_device_id, tokenDevice.organization_id]);
  const record = r.rows[0];
  if (!record) return { status: 410, error: "This enrollment code's company device was removed — ask your administrator for a new QR code" };
  if (record.status !== "available") return { status: 409, error: "This company device is already enrolled — ask your administrator for a new QR code" };
  if (!requireHardware) return { record };
  const mismatch = module.exports.verifyHardware(record, hw || {});
  if (mismatch) return { status: 403, error: mismatch, record };
  return { record };
}

module.exports.checkPreApprovedForToken = checkPreApprovedForToken;
