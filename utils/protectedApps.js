// Apps that Organization Admins and Department Managers may never block or
// uninstall on a device:
//   - the CyberNest Agent itself (removing/hiding it would end management)
//   - every app of the Super Admin Policy Template assigned to the organization
//
// Returned reasons: "system" (CyberNest Agent) | "template" (Policy Template app)

const AGENT_PACKAGE = "com.cybernest.agent";

const MESSAGES = {
  system: "CyberNest Agent is system protected and cannot be blocked or uninstalled",
  template: "This app is managed by the organization's Policy Template and cannot be blocked or uninstalled",
};

// Package names of the organization's active Policy Template (plus any
// application the template manages inside the organization).
async function templatePackages(db, organizationId) {
  if (!organizationId) return new Set();
  const r = await db.query(
    `SELECT pta.package_name
       FROM organizations o
       JOIN policy_template_apps pta ON pta.template_id = o.policy_template_id
      WHERE o.id = $1
     UNION
     SELECT a.package_name FROM applications a
      WHERE a.organization_id = $1 AND a.template_app_id IS NOT NULL`,
    [organizationId]
  );
  return new Set(r.rows.map((row) => row.package_name));
}

// Map package_name -> reason for one organization.
async function getProtectedPackages(db, organizationId) {
  const map = new Map();
  (await templatePackages(db, organizationId)).forEach((pkg) => map.set(pkg, "template"));
  map.set(AGENT_PACKAGE, "system");
  return map;
}

// { reason, message } when the package is protected in this organization, else null.
async function protectionFor(db, organizationId, packageName) {
  if (!packageName) return null;
  if (packageName === AGENT_PACKAGE) return { reason: "system", message: MESSAGES.system };
  const pkgs = await templatePackages(db, organizationId);
  if (pkgs.has(packageName)) return { reason: "template", message: MESSAGES.template };
  return null;
}

module.exports = { AGENT_PACKAGE, getProtectedPackages, protectionFor };
