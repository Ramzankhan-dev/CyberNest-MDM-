const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const rateLimit = require("express-rate-limit");
const pool = require("../config/db");
const requireAuth = require("../middleware/auth");
const logAudit = require("../utils/auditLog");
const { notifyFailedLoginLockout } = require("../utils/adminNotifications");
const { assignDeviceToLoggedInEmployee, AssignmentError } = require("../utils/deviceAssignment");
const { sendOtpEmail } = require("../config/mailer");
const { passwordRuleError } = require("../utils/passwordRules");
const { generateOtp, debugLogOtp } = require("../utils/otp");
const { resolveDevice } = require("../middleware/deviceAuth");

const router = express.Router();

const MAX_FAILED_ATTEMPTS = 5;
const LOCK_DURATION_MINUTES = 15;
const OTP_EXPIRY_MINUTES = 5;
const MAX_OTP_ATTEMPTS = 5;
const MAX_OTP_RESENDS = 3;

const loginRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  message: { error: "Too many login attempts from this network. Please try again later." },
});

// Used when no account matches, so a wrong email takes about as long as a
// wrong password (no timing hint about which emails are registered).
const DUMMY_HASH = bcrypt.hashSync("cybernest-dummy-password", 10);

// Signs a dashboard access token. Used by both /login and /refresh so the
// two always carry the same claims and the same lifetime.
function signUserToken(user, sessionTimeoutMinutes) {
  return jwt.sign(
    {
      id: user.id,
      email: user.email,
      role: user.role_name || user.role,
      organization_id: user.organization_id,
      is_super_admin: !!user.is_super_admin,
    },
    process.env.JWT_SECRET,
    { expiresIn: `${sessionTimeoutMinutes || 1440}m` }
  );
}

async function getOrgSecuritySettings(organizationId) {
  let settings = { max_failed_login_attempts: MAX_FAILED_ATTEMPTS, lockout_duration_minutes: LOCK_DURATION_MINUTES, session_timeout_minutes: 1440 };
  if (organizationId) {
    const r = await pool.query("SELECT * FROM organization_settings WHERE organization_id = $1", [organizationId]);
    if (r.rows[0]) settings = { ...settings, ...r.rows[0] };
  }
  return settings;
}

// Account-state checks shared by /login and /refresh. Returns
// { status, error, details } when the account may not sign in, else null.
async function accountBlockReason(user) {
  if (user.status === "suspended") {
    return { status: 403, error: "Your account has been disabled. Contact your administrator.", details: "Account suspended" };
  }
  if (!user.is_super_admin && user.organization_id && (!user.org_status || user.org_status === "inactive")) {
    return { status: 403, error: "This organization has been deleted. Dashboard access is no longer available.", details: "Organization deleted" };
  }
  if (!user.is_super_admin && user.org_status === "suspended") {
    return { status: 403, error: "Your organization has been suspended. Contact CyberNest support.", details: "Organization suspended" };
  }
  if (user.role_name === "DepartmentManager") {
    const dept = await pool.query("SELECT status FROM departments WHERE manager_id = $1", [user.id]);
    if (dept.rows[0] && dept.rows[0].status !== "active") {
      return { status: 403, error: "This department is disabled. Contact your Organization Admin.", details: "Department disabled" };
    }
  }
  return null;
}

// NOTE: the old public POST /api/auth/register route was removed — it let
// anyone on the internet create an organization + admin account. New
// organizations are created only by the Super Admin (POST /api/organizations).

// ===================== LOGIN (SRS-001) =====================
router.post("/login", loginRateLimiter, async (req, res) => {
  try {
    const { email, password, selected_role } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: "Email and password are required" });
    }
    if (typeof email !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ error: "Enter a valid email address" });
    }

    const result = await pool.query(
      `SELECT u.*, r.name AS role_name, o.status AS org_status, o.name AS organization_name FROM users u
       LEFT JOIN roles r ON u.role_id = r.id
       LEFT JOIN organizations o ON u.organization_id = o.id
       WHERE u.email = $1`,
      [email]
    );
    const user = result.rows[0];

    if (!user) {
      await bcrypt.compare(String(password), DUMMY_HASH); // same timing as a wrong password
      await logAudit({ action: "login_failed", status: "failure", req, details: `No account for ${email}` });
      return res.status(401).json({ error: "Invalid email or password" });
    }

    if (user.locked_until && new Date(user.locked_until) > new Date()) {
      return res.status(429).json({ error: `Too many failed attempts. Try again after ${new Date(user.locked_until).toLocaleTimeString()}.` });
    }

    // SRS-017: Security settings (lockout threshold/duration, session
    // length) are per-organization configurable.
    const orgSettings = await getOrgSecuritySettings(user.organization_id);

    // The password is checked FIRST. Only someone who knows the password
    // learns anything else about the account (role, suspended, ...), so the
    // login form can't be used to discover which emails exist or their roles.
    const validPassword = await bcrypt.compare(String(password), user.password_hash || DUMMY_HASH);
    if (!validPassword || !user.password_hash) {
      const attempts = (user.failed_login_attempts || 0) + 1;
      const shouldLock = attempts >= orgSettings.max_failed_login_attempts;
      const lockedUntil = shouldLock ? new Date(Date.now() + orgSettings.lockout_duration_minutes * 60 * 1000) : null;
      await pool.query(
        `UPDATE users SET failed_login_attempts = $1, locked_until = $2 WHERE id = $3`,
        [shouldLock ? 0 : attempts, lockedUntil, user.id]
      );
      await logAudit({ userId: user.id, organizationId: user.organization_id, action: "login_failed", status: "failure", req, details: shouldLock ? "Wrong password — account locked" : "Wrong password" });

      // Admin notification bell: ONE critical alert when the account actually
      // locks (not on every wrong password). Best-effort — never changes the response.
      if (shouldLock) {
        const ip = req.headers["x-forwarded-for"] || req.socket?.remoteAddress || null;
        await notifyFailedLoginLockout({ user, attempts, lockedUntil, ip });
      }
      return res.status(401).json({ error: "Invalid email or password" });
    }

    // The Login screen's role dropdown is a UX convenience (routes the
    // person to the right portal view) — it is NOT the source of
    // truth for authorization. A mismatched selection is rejected.
    const actualRole = user.is_super_admin ? "SuperAdmin" : user.role_name;
    if (selected_role && actualRole !== selected_role && user.role_name !== selected_role) {
      await logAudit({ userId: user.id, organizationId: user.organization_id, action: "login_failed", status: "failure", req, details: `Role mismatch: selected ${selected_role}, account is ${user.role_name}` });
      return res.status(401).json({ error: `This account is not a ${String(selected_role).replace(/([A-Z])/g, " $1").trim()}` });
    }

    const blocked = await accountBlockReason(user);
    if (blocked) {
      await logAudit({ userId: user.id, organizationId: user.organization_id, action: "login_failed", status: "failure", req, details: blocked.details });
      return res.status(blocked.status).json({ error: blocked.error });
    }

    await pool.query("UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = $1", [user.id]);

    const token = signUserToken(user, orgSettings.session_timeout_minutes);

    const refreshToken = crypto.randomBytes(40).toString("hex");
    await pool.query(
      `INSERT INTO sessions (user_id, refresh_token, ip_address, browser_info, expires_at)
       VALUES ($1, $2, $3, $4, $5)`,
      [
        user.id,
        refreshToken,
        req.headers["x-forwarded-for"] || req.socket.remoteAddress,
        req.headers["user-agent"],
        new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
      ]
    );

    await logAudit({ userId: user.id, organizationId: user.organization_id, action: "login_success", status: "success", req });

    let departmentName = null;
    if (user.role_name === "DepartmentManager") {
      const deptResult = await pool.query("SELECT name FROM departments WHERE manager_id = $1", [user.id]);
      departmentName = deptResult.rows[0]?.name || null;
    }

    res.json({
      success: true,
      message: "Login successful",
      token,
      refreshToken,
      role: user.role_name || user.role,
      organizationId: user.organization_id,
      user: {
        id: user.id, name: user.name, email: user.email, role: user.role_name || user.role,
        organization_id: user.organization_id, is_super_admin: !!user.is_super_admin,
        organization_name: user.is_super_admin ? null : (user.organization_name || null),
        department_name: departmentName,
        avatar_url: user.avatar_url || null,
      },
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// POST /api/auth/refresh   Body: { refreshToken }
// Issues a new access token with the SAME claims as /login (including
// is_super_admin) and the organization's configured session length. The
// account is re-checked, so a suspended user / organization / department
// can no longer keep a session alive with an old refresh token.
router.post("/refresh", async (req, res) => {
  try {
    const { refreshToken } = req.body || {};
    if (!refreshToken || typeof refreshToken !== "string") {
      return res.status(400).json({ error: "refreshToken is required" });
    }

    const result = await pool.query(
      `SELECT s.id AS session_id, u.*, r.name AS role_name, o.status AS org_status FROM sessions s
       JOIN users u ON s.user_id = u.id
       LEFT JOIN roles r ON u.role_id = r.id
       LEFT JOIN organizations o ON u.organization_id = o.id
       WHERE s.refresh_token = $1 AND s.revoked = FALSE AND s.expires_at > NOW()`,
      [refreshToken]
    );
    const user = result.rows[0];
    if (!user) {
      return res.status(401).json({ error: "Invalid or expired refresh token" });
    }

    const blocked = await accountBlockReason(user);
    if (blocked) {
      await pool.query("UPDATE sessions SET revoked = TRUE WHERE id = $1", [user.session_id]);
      return res.status(blocked.status).json({ error: blocked.error });
    }

    const orgSettings = await getOrgSecuritySettings(user.organization_id);
    const token = signUserToken(user, orgSettings.session_timeout_minutes);

    res.json({ token });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// POST /api/auth/logout   Body: { refreshToken }
// Revokes the dashboard session on the server, so the refresh token can't be
// used again after the user signs out.
router.post("/logout", async (req, res) => {
  try {
    const { refreshToken } = req.body || {};
    if (refreshToken && typeof refreshToken === "string") {
      await pool.query("UPDATE sessions SET revoked = TRUE WHERE refresh_token = $1", [refreshToken]);
    }
    res.json({ success: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// ===================== FORGOT PASSWORD (SRS-002) =====================

router.post("/forgot-password", async (req, res) => {
  try {
    const { email } = req.body;
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ error: "Enter a valid email address" });
    }

    const userResult = await pool.query("SELECT id FROM users WHERE email = $1", [email]);
    const user = userResult.rows[0];
    if (!user) {
      return res.json({ message: "If that email is registered, a verification code has been sent." });
    }

    const recentResends = await pool.query(
      `SELECT COUNT(*) FROM password_reset_tokens WHERE user_id = $1 AND created_at > NOW() - INTERVAL '15 minutes'`,
      [user.id]
    );
    if (parseInt(recentResends.rows[0].count) >= MAX_OTP_RESENDS) {
      return res.status(429).json({ error: "Too many code requests. Please wait before requesting another." });
    }

    // Cryptographically secure code; it is NEVER written to the server logs
    // (set DEBUG_OTP=true locally if you need to see it while testing).
    const otp = generateOtp();
    const otpHash = await bcrypt.hash(otp, 10);
    const expiresAt = new Date(Date.now() + OTP_EXPIRY_MINUTES * 60 * 1000);

    // Only the newest code is valid — older unused codes stop working.
    await pool.query("UPDATE password_reset_tokens SET used = TRUE WHERE user_id = $1 AND used = FALSE", [user.id]);
    await pool.query(
      `INSERT INTO password_reset_tokens (user_id, otp_hash, expires_at) VALUES ($1, $2, $3)`,
      [user.id, otpHash, expiresAt]
    );
    debugLogOtp("Password reset code", email, otp);

    try {
      await sendOtpEmail(email, otp);
    } catch (emailErr) {
      // The response stays the same (no hint whether the email exists);
      // the failure is only recorded server-side, without the code.
      console.error("Password reset email failed:", emailErr.message);
    }

    await logAudit({ userId: user.id, action: "password_reset_requested", status: "success", req, details: email });

    res.json({ message: "If that email is registered, a verification code has been sent." });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

router.post("/verify-otp", async (req, res) => {
  try {
    const { email, otp } = req.body;
    if (!email || !otp || !/^\d{6}$/.test(otp)) {
      return res.status(400).json({ error: "A valid 6-digit code is required" });
    }

    const userResult = await pool.query("SELECT id FROM users WHERE email = $1", [email]);
    const user = userResult.rows[0];
    if (!user) {
      return res.status(400).json({ error: "Invalid verification code" });
    }

    const tokenResult = await pool.query(
      `SELECT * FROM password_reset_tokens
       WHERE user_id = $1 AND used = FALSE
       ORDER BY created_at DESC LIMIT 1`,
      [user.id]
    );
    const resetToken = tokenResult.rows[0];
    if (!resetToken) {
      return res.status(400).json({ error: "Invalid verification code" });
    }
    if (new Date(resetToken.expires_at) < new Date()) {
      return res.status(400).json({ error: "Verification code has expired" });
    }
    if (resetToken.attempts >= MAX_OTP_ATTEMPTS) {
      return res.status(429).json({ error: "Too many incorrect attempts. Please request a new code." });
    }

    const validOtp = await bcrypt.compare(String(otp), resetToken.otp_hash);
    if (!validOtp) {
      await pool.query("UPDATE password_reset_tokens SET attempts = attempts + 1 WHERE id = $1", [resetToken.id]);
      return res.status(400).json({ error: "Invalid verification code" });
    }

    await pool.query("UPDATE password_reset_tokens SET verified = TRUE WHERE id = $1", [resetToken.id]);
    res.json({ message: "Code verified" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

router.post("/reset-password", async (req, res) => {
  try {
    const { email, otp, password } = req.body;
    if (!email || !otp || !password) {
      return res.status(400).json({ error: "email, otp and password are required" });
    }
    const ruleError = passwordRuleError(password);
    if (ruleError) return res.status(400).json({ error: ruleError });

    const userResult = await pool.query("SELECT id, organization_id FROM users WHERE email = $1", [email]);
    const user = userResult.rows[0];
    if (!user) {
      return res.status(400).json({ error: "Invalid verification code" });
    }

    const tokenResult = await pool.query(
      `SELECT * FROM password_reset_tokens
       WHERE user_id = $1 AND verified = TRUE AND used = FALSE
       ORDER BY created_at DESC LIMIT 1`,
      [user.id]
    );
    const resetToken = tokenResult.rows[0];
    if (!resetToken) {
      return res.status(400).json({ error: "Please verify your code first" });
    }
    if (resetToken.attempts >= MAX_OTP_ATTEMPTS) {
      return res.status(429).json({ error: "Too many incorrect attempts. Please request a new code." });
    }
    const validOtp = await bcrypt.compare(String(otp), resetToken.otp_hash);
    if (!validOtp || new Date(resetToken.expires_at) < new Date()) {
      if (!validOtp) await pool.query("UPDATE password_reset_tokens SET attempts = attempts + 1 WHERE id = $1", [resetToken.id]);
      return res.status(400).json({ error: "Verification code is invalid or expired" });
    }

    const newHash = await bcrypt.hash(password, 10);
    await pool.query("UPDATE users SET password_hash = $1, failed_login_attempts = 0, locked_until = NULL WHERE id = $2", [newHash, user.id]);
    await pool.query("UPDATE employees SET password_hash = $1 WHERE linked_user_id = $2", [newHash, user.id]);
    await pool.query("UPDATE password_reset_tokens SET used = TRUE WHERE id = $1", [resetToken.id]);

    await pool.query("UPDATE sessions SET revoked = TRUE WHERE user_id = $1", [user.id]);

    await logAudit({ userId: user.id, organizationId: user.organization_id, action: "password_reset_completed", status: "success", req });

    res.json({ message: "Password updated successfully" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// ===================== PROFILE (existing) =====================

// ---- Profile picture ----
const AVATAR_MAX_CHARS = 150000; // data URL length; the client sends ~60 KB images
const AVATAR_PATTERN = /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/]+=*$/;

router.get("/me", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT u.id, u.name, u.email, u.organization_id, u.avatar_url,
              COALESCE(u.is_super_admin, FALSE) AS is_super_admin,
              COALESCE(r.name, u.role) AS role
         FROM users u
         LEFT JOIN roles r ON r.id = u.role_id
        WHERE u.id = $1`,
      [req.user.id]
    );
    if (!result.rows[0]) return res.status(404).json({ error: "User not found" });
    res.json(result.rows[0]);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

router.put("/avatar", requireAuth, async (req, res) => {
  try {
    const image = req.body && req.body.image;
    if (typeof image !== "string" || !AVATAR_PATTERN.test(image)) {
      return res.status(400).json({ error: "Please upload a JPG, PNG or WebP image" });
    }
    if (image.length > AVATAR_MAX_CHARS) {
      return res.status(413).json({ error: "Image is too large. Try a smaller photo." });
    }
    await pool.query("UPDATE users SET avatar_url = $1 WHERE id = $2", [image, req.user.id]);
    res.json({ message: "Profile picture updated", avatar_url: image });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

router.delete("/avatar", requireAuth, async (req, res) => {
  try {
    await pool.query("UPDATE users SET avatar_url = NULL WHERE id = $1", [req.user.id]);
    res.json({ message: "Profile picture removed", avatar_url: null });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});


router.patch("/change-password", requireAuth, async (req, res) => {
  try {
    const { current_password, new_password } = req.body;
    if (!current_password || !new_password) {
      return res.status(400).json({ error: "current_password and new_password are required" });
    }
    const ruleError = passwordRuleError(new_password);
    if (ruleError) return res.status(400).json({ error: ruleError });

    const result = await pool.query("SELECT * FROM users WHERE id = $1", [req.user.id]);
    const user = result.rows[0];
    if (!user) {
      return res.status(404).json({ error: "User not found" });
    }

    const validPassword = await bcrypt.compare(current_password, user.password_hash);
    if (!validPassword) {
      return res.status(401).json({ error: "Current password is incorrect" });
    }

    const newHash = await bcrypt.hash(new_password, 10);
    await pool.query("UPDATE users SET password_hash = $1 WHERE id = $2", [newHash, req.user.id]);
    // A Department Manager's employee login uses the same password — keep both in sync.
    await pool.query("UPDATE employees SET password_hash = $1 WHERE linked_user_id = $2", [newHash, req.user.id]);
    await logAudit({ userId: req.user.id, organizationId: req.user.organization_id, action: "password_changed", status: "success", req });

    res.json({ message: "Password updated successfully" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// ===================== EMPLOYEE LOGIN (SRS-A04) =====================
// Separate from the Admin/SuperAdmin login above — a different table
// (employees, not users), a different id space, and JWTs carry
// { type: "employee" } so the two can never be confused by
// middleware. Login is only required when the device's Enrollment
// Profile has require_employee_login = true (BR-01) — that check
// happens on the agent side (it decides whether to show this screen
// at all); this endpoint just authenticates whoever is presented.

const EMPLOYEE_MAX_FAILED_ATTEMPTS = 5;
const EMPLOYEE_LOCK_MINUTES = 15;

// Why an employee may not sign in / refresh: their own status, their
// department's status, or their organization's status.
function employeeBlockReason(employee) {
  if (employee.status !== "active") return "Your account has been disabled";
  if (employee.department_status && employee.department_status !== "active") return "Your department has been disabled. Contact your administrator.";
  if (!employee.org_status || employee.org_status === "inactive") return "This organization has been deleted";
  if (employee.org_status === "suspended") return "Your organization has been suspended. Contact your administrator.";
  return null;
}

const EMPLOYEE_SELECT = `SELECT e.*, d.name AS department_name, d.organization_id, d.status AS department_status, o.status AS org_status
       FROM employees e
       JOIN departments d ON e.department_id = d.id
       LEFT JOIN organizations o ON d.organization_id = o.id`;

router.post("/employee-login", loginRateLimiter, async (req, res) => {
  try {
    const { employee_id, password } = req.body; // employee_id = employee_code OR email
    if (!employee_id || !password || typeof employee_id !== "string") {
      return res.status(400).json({ error: "Employee ID and password are required" });
    }

    const result = await pool.query(`${EMPLOYEE_SELECT} WHERE e.employee_code = $1 OR LOWER(e.email) = LOWER($1)`, [employee_id.trim()]);

    // The same Employee ID / email can exist in more than one organization.
    // Never guess which one is meant — only a unique match may sign in.
    if (result.rows.length > 1) {
      await bcrypt.compare(String(password), DUMMY_HASH);
      await logAudit({ action: "employee_login_failed", status: "failure", req, details: `Ambiguous Employee ID ${employee_id} (${result.rows.length} matches)` });
      return res.status(409).json({ error: "This Employee ID matches more than one account. Contact your administrator." });
    }
    const employee = result.rows[0];

    if (!employee || !employee.password_hash) {
      await bcrypt.compare(String(password), DUMMY_HASH);
      await logAudit({ action: "employee_login_failed", status: "failure", req, details: `No account/password set for ${employee_id}` });
      return res.status(401).json({ error: "Invalid Employee ID or Password" });
    }

    if (employee.locked_until && new Date(employee.locked_until) > new Date()) {
      return res.status(429).json({ error: `Too many failed attempts. Try again after ${new Date(employee.locked_until).toLocaleTimeString()}.` });
    }

    // Password first — nothing about the account is revealed to a wrong password.
    const validPassword = await bcrypt.compare(String(password), employee.password_hash);
    if (!validPassword) {
      const attempts = (employee.failed_login_attempts || 0) + 1;
      const shouldLock = attempts >= EMPLOYEE_MAX_FAILED_ATTEMPTS;
      await pool.query(
        "UPDATE employees SET failed_login_attempts = $1, locked_until = $2 WHERE id = $3",
        [shouldLock ? 0 : attempts, shouldLock ? new Date(Date.now() + EMPLOYEE_LOCK_MINUTES * 60 * 1000) : null, employee.id]
      );
      await logAudit({ organizationId: employee.organization_id, action: "employee_login_failed", status: "failure", req, details: shouldLock ? `${employee.employee_code}: wrong password — account locked` : `${employee.employee_code}: wrong password` });
      return res.status(401).json({ error: "Invalid Employee ID or Password" });
    }

    const blocked = employeeBlockReason(employee);
    if (blocked) {
      await logAudit({ organizationId: employee.organization_id, action: "employee_login_failed", status: "failure", req, details: `${employee.employee_code}: ${blocked}` });
      return res.status(403).json({ error: blocked });
    }

    await pool.query("UPDATE employees SET failed_login_attempts = 0, locked_until = NULL WHERE id = $1", [employee.id]);

    // The device the employee logged in on becomes their device (and joins their department if it had none).
    // Only a device that proves itself with its device token (or a legacy device
    // that has no token yet) can be linked this way.
    if (req.body.device_uid) {
      try {
        const deviceCheck = await resolveDevice(req, res);
        // Unknown device_uid: nothing to link, the login itself is still valid (same as before).
        if (deviceCheck.error && deviceCheck.status !== 404) return res.status(deviceCheck.status).json({ error: deviceCheck.error });
        const linked = deviceCheck.device ? await assignDeviceToLoggedInEmployee(pool, employee, deviceCheck.device.device_uid) : null;
        if (linked) {
          await logAudit({ organizationId: employee.organization_id, action: "device_assigned", status: "success", req, details: `${deviceCheck.device.device_uid} -> employee ${employee.employee_code} (employee login)` });
        }
      } catch (assignErr) {
        if (assignErr instanceof AssignmentError) {
          await logAudit({ organizationId: employee.organization_id, action: "employee_login_failed", status: "failure", req, details: `${employee.employee_code}: ${assignErr.message}` });
          return res.status(assignErr.status).json({ error: assignErr.message });
        }
        throw assignErr;
      }
    }

    const token = jwt.sign(
      { type: "employee", id: employee.id, employee_code: employee.employee_code, department_id: employee.department_id, organization_id: employee.organization_id },
      process.env.JWT_SECRET,
      { expiresIn: "7d" }
    );
    const refreshToken = crypto.randomBytes(40).toString("hex");
    await pool.query(
      `INSERT INTO employee_sessions (employee_id, refresh_token, device_uid, ip_address, expires_at)
       VALUES ($1, $2, $3, $4, $5)`,
      [employee.id, refreshToken, req.body.device_uid || null, req.headers["x-forwarded-for"] || req.socket.remoteAddress, new Date(Date.now() + 30 * 24 * 60 * 60 * 1000)]
    );

    await logAudit({ organizationId: employee.organization_id, action: "employee_login_success", status: "success", req, details: employee.employee_code });

    res.json({
      success: true,
      token,
      refreshToken,
      employee: {
        id: employee.id, name: employee.name, employee_code: employee.employee_code,
        email: employee.email, department: employee.department_name, role: employee.role,
      },
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

router.post("/employee-refresh", async (req, res) => {
  try {
    const { refreshToken } = req.body || {};
    if (!refreshToken || typeof refreshToken !== "string") return res.status(400).json({ error: "refreshToken is required" });

    const result = await pool.query(
      `SELECT es.id AS session_id, es.employee_id, es.expires_at, e.employee_code, e.department_id, e.status,
              d.organization_id, d.status AS department_status, o.status AS org_status
       FROM employee_sessions es
       JOIN employees e ON es.employee_id = e.id
       JOIN departments d ON e.department_id = d.id
       LEFT JOIN organizations o ON d.organization_id = o.id
       WHERE es.refresh_token = $1 AND es.revoked = FALSE`,
      [refreshToken]
    );
    const session = result.rows[0];
    if (!session || new Date(session.expires_at) < new Date()) {
      return res.status(401).json({ error: "Session expired — please log in again" });
    }
    const blocked = employeeBlockReason(session);
    if (blocked) {
      await pool.query("UPDATE employee_sessions SET revoked = TRUE WHERE id = $1", [session.session_id]);
      return res.status(401).json({ error: blocked });
    }

    const token = jwt.sign(
      { type: "employee", id: session.employee_id, employee_code: session.employee_code, department_id: session.department_id, organization_id: session.organization_id },
      process.env.JWT_SECRET,
      { expiresIn: "7d" }
    );
    res.json({ success: true, token });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

router.post("/employee-logout", async (req, res) => {
  try {
    const { refreshToken } = req.body;
    if (refreshToken) {
      await pool.query("UPDATE employee_sessions SET revoked = TRUE WHERE refresh_token = $1", [refreshToken]);
    }
    res.json({ success: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

module.exports = router;
