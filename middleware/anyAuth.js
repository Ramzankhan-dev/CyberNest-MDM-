const jwt = require("jsonwebtoken");
const pool = require("../config/db");

// Authenticates EITHER a dashboard user (users table) OR an Android-Agent
// employee (employees table) and normalizes both into req.aiIdentity.
//
// This is the only place the AI Support Assistant decides WHO the caller
// is. Role, organization and user id always come from the verified JWT +
// database — never from the request body — so a client cannot spoof a role
// or read another organization's knowledge.
//
// req.aiIdentity = {
//   kind: "user" | "employee",
//   userId, displayName, role,
//   organizationId, isSuperAdmin, departmentId?
// }
async function requireAnyAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ error: "No token provided" });
  }

  const token = authHeader.split(" ")[1];
  let decoded;
  try {
    decoded = jwt.verify(token, process.env.JWT_SECRET);
  } catch {
    return res.status(401).json({ error: "Invalid or expired token" });
  }

  try {
    // ---- Employee (Android Agent) token ----
    if (decoded.type === "employee") {
      // Employees have no organization_id column of their own — their
      // organization comes from the department they belong to (same join the
      // employee-login route uses).
      const result = await pool.query(
        `SELECT e.id, e.employee_code, e.name, e.status, e.department_id, d.organization_id
           FROM employees e
           LEFT JOIN departments d ON e.department_id = d.id
          WHERE e.id = $1`,
        [decoded.id]
      );
      const emp = result.rows[0];
      if (!emp) return res.status(401).json({ error: "Invalid or expired token" });
      if (emp.status !== "active") return res.status(403).json({ error: "Your account has been disabled" });

      req.aiIdentity = {
        kind: "employee",
        userId: emp.id,
        displayName: emp.name || emp.employee_code,
        role: "Employee",
        organizationId: emp.organization_id || null,
        departmentId: emp.department_id || null,
        isSuperAdmin: false,
      };
      return next();
    }

    // ---- Dashboard user token ----
    // Same rule as middleware/auth.js: the account must still exist and not be
    // suspended, and the super-admin flag comes from the database, not the token.
    const userRow = await pool.query("SELECT status, is_super_admin FROM users WHERE id = $1", [decoded.id]);
    if (!userRow.rows[0]) return res.status(401).json({ error: "Invalid or expired token" });
    if (userRow.rows[0].status === "suspended") {
      return res.status(403).json({ error: "Your account has been disabled. Contact your administrator." });
    }
    const isSuper = !!userRow.rows[0].is_super_admin;

    // Mirror requireAuth: a deleted organization cuts off its dashboard users.
    if (!isSuper && decoded.organization_id) {
      const org = await pool.query("SELECT status FROM organizations WHERE id = $1", [decoded.organization_id]);
      if (!org.rows[0] || org.rows[0].status === "inactive") {
        return res.status(403).json({ error: "This organization has been deleted. Dashboard access is no longer available." });
      }
    }

    req.aiIdentity = {
      kind: "user",
      userId: decoded.id,
      displayName: decoded.email || null,
      role: isSuper ? "SuperAdmin" : (decoded.role || null),
      organizationId: decoded.organization_id || null,
      isSuperAdmin: isSuper,
    };
    return next();
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: "Server error" });
  }
}

module.exports = requireAnyAuth;
