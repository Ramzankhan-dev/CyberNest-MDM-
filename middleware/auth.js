const jwt = require("jsonwebtoken");
const pool = require("../config/db");

// Protects admin-only routes. Checks for a valid token in the
// Authorization header: "Bearer <token>"
// Also rejects tokens belonging to:
//   - an employee (agent) token — those are only for /api/agent + employee routes
//   - a user that was deleted or suspended after the token was issued
//   - an organization that has been deleted ('inactive') or suspended
//   - a Department Manager whose department is disabled
// so these take effect immediately instead of waiting for the JWT to expire.
async function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ error: "No token provided" });
  }

  const token = authHeader.split(" ")[1];
  let decoded;
  try {
    decoded = jwt.verify(token, process.env.JWT_SECRET);
  } catch (err) {
    return res.status(401).json({ error: "Invalid or expired token" });
  }

  // Employee tokens (issued to the Android agent by /api/auth/employee-login)
  // are signed with the same secret but must never open dashboard routes.
  if (decoded.type === "employee" || !decoded.id) {
    return res.status(401).json({ error: "Invalid or expired token" });
  }

  try {
    const result = await pool.query(
      `SELECT u.status, u.is_super_admin, o.status AS org_status
       FROM users u LEFT JOIN organizations o ON u.organization_id = o.id
       WHERE u.id = $1`,
      [decoded.id]
    );
    const row = result.rows[0];
    if (!row) {
      return res.status(401).json({ error: "Invalid or expired token" });
    }
    if (row.status === "suspended") {
      return res.status(403).json({ error: "Your account has been disabled. Contact your administrator." });
    }
    // The super-admin flag always comes from the database, never only from the token.
    decoded.is_super_admin = !!row.is_super_admin;

    if (!decoded.is_super_admin && decoded.organization_id) {
      // org_status null = organization was permanently deleted.
      if (!row.org_status || row.org_status === "inactive") {
        return res.status(403).json({ error: "This organization has been deleted. Dashboard access is no longer available." });
      }
      if (row.org_status === "suspended") {
        return res.status(403).json({ error: "Your organization has been suspended. Contact CyberNest support." });
      }
    }

    // A Department Manager loses dashboard access as soon as their department is disabled.
    if (decoded.role === "DepartmentManager") {
      const dept = await pool.query("SELECT status FROM departments WHERE manager_id = $1", [decoded.id]);
      if (dept.rows[0] && dept.rows[0].status !== "active") {
        return res.status(403).json({ error: "This department is disabled. Contact your Organization Admin." });
      }
    }
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: "Server error" });
  }

  req.user = decoded; // { id, email, role, organization_id, is_super_admin }
  next();
}

module.exports = requireAuth;
