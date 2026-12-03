const crypto = require("crypto");
const pool = require("../config/db");

// Authenticates calls made by the Android agent.
//
// Every enrolled device gets its own secret "device token" (random 32 bytes).
// Only its SHA-256 hash is stored (devices.device_token_hash). The agent sends
// the raw token in the "X-Device-Token" header on every request, so knowing a
// device_uid (it is printed in the QR code / shown on the dashboard) is no
// longer enough to impersonate a device.
//
// Legacy devices (enrolled before this change, device_token_hash IS NULL):
//   - an updated agent sends "X-Agent-Supports-Token: 1"; on its first call the
//     server issues a token once and returns it in the "X-Device-Token-Issued"
//     response header (the agent stores it and uses it from then on).
//   - an old agent build (no such header) keeps working by device_uid only, so
//     devices are not cut off before the new APK is installed. Set
//     REQUIRE_DEVICE_TOKEN=true once every device runs the new agent to block
//     legacy access completely.

const TOKEN_HEADER = "x-device-token";
const SUPPORTS_HEADER = "x-agent-supports-token";
const ISSUED_HEADER = "X-Device-Token-Issued";

function hashToken(token) {
  return crypto.createHash("sha256").update(String(token)).digest("hex");
}

function newToken() {
  return crypto.randomBytes(32).toString("hex");
}

function deviceUidFrom(req) {
  return (req.params && req.params.device_uid) || (req.query && req.query.device_uid) || (req.body && req.body.device_uid) || null;
}

function agentSupportsToken(req) {
  return req.headers[SUPPORTS_HEADER] === "1";
}

// Gives a device a fresh token (only if it has none yet — the WHERE clause makes
// concurrent first calls safe: exactly one of them wins). Returns the raw token
// or null when another request issued one first.
async function issueTokenIfMissing(deviceId, res) {
  const token = newToken();
  const result = await pool.query(
    "UPDATE devices SET device_token_hash = $1 WHERE id = $2 AND device_token_hash IS NULL RETURNING id",
    [hashToken(token), deviceId]
  );
  if (result.rows.length === 0) return null;
  if (res) res.setHeader(ISSUED_HEADER, token);
  return token;
}

// Always replaces the token (used at enrollment confirm).
async function issueNewToken(deviceId, res) {
  const token = newToken();
  await pool.query("UPDATE devices SET device_token_hash = $1 WHERE id = $2", [hashToken(token), deviceId]);
  if (res) res.setHeader(ISSUED_HEADER, token);
  return token;
}

// Resolves which device is calling. Returns { device } or { status, error }.
async function resolveDevice(req, res) {
  const token = req.headers[TOKEN_HEADER];
  const uid = deviceUidFrom(req);

  if (token) {
    const found = await pool.query("SELECT * FROM devices WHERE device_token_hash = $1", [hashToken(token)]);
    const device = found.rows[0];
    if (!device) return { status: 401, error: "Invalid device token — enroll this device again" };
    if (uid && uid !== device.device_uid) return { status: 403, error: "Device token does not match this device" };
    return { device };
  }

  if (!uid) return { status: 400, error: "device_uid is required" };
  const found = await pool.query("SELECT * FROM devices WHERE device_uid = $1", [uid]);
  const device = found.rows[0];
  if (!device) return { status: 404, error: "Device not found" };
  if (device.device_token_hash) return { status: 401, error: "Device token required" };
  if (process.env.REQUIRE_DEVICE_TOKEN === "true" && !agentSupportsToken(req)) {
    return { status: 401, error: "Device token required — update the CyberNest Agent app" };
  }

  // Legacy device: hand out its token now if the agent can store it.
  if (agentSupportsToken(req)) await issueTokenIfMissing(device.id, res);
  return { device, legacy: true };
}

async function requireDevice(req, res, next) {
  try {
    const result = await resolveDevice(req, res);
    if (result.error) return res.status(result.status).json({ error: result.error });
    req.device = result.device;
    next();
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
}

// Checks that the caller is allowed to act for a specific (already loaded) device,
// e.g. the device a command belongs to. Returns true/false.
function tokenMatchesDevice(req, device) {
  if (!device) return false;
  const token = req.headers[TOKEN_HEADER];
  if (!device.device_token_hash) {
    // A caller presenting a token is some OTHER (token-holding) device — never
    // let it act for this one.
    if (token) return false;
    // Legacy device (no token issued yet) — same rule as resolveDevice().
    return !(process.env.REQUIRE_DEVICE_TOKEN === "true" && !agentSupportsToken(req));
  }
  if (!token) return false;
  const a = Buffer.from(hashToken(token), "hex");
  const b = Buffer.from(device.device_token_hash, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

module.exports = {
  requireDevice,
  resolveDevice,
  issueNewToken,
  issueTokenIfMissing,
  tokenMatchesDevice,
  hashToken,
  agentSupportsToken,
};
