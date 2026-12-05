const pool = require("../config/db");
const admin = require("../config/firebase");
const logAudit = require("./auditLog");
const { deviceLabel } = require("./deviceName");

// Super Admin Policy Templates — keeps every organization's Applications in
// step with the template assigned to it.
//
// A template app becomes, inside each linked organization:
//   - an `applications` row with install_type 'Locked' and template_app_id set
//     (Org Admins can't edit, block, unassign or delete it — see routes/applications.js)
//   - an `app_packages` row whose template_app_id points at the template's APK
//     (the bytes are stored once, in policy_template_apps)
//   - an assignment to every enrolled device of the organization, which is what
//     makes the agent block its uninstall (GET /api/agent/required-apps -> locked)
// and an install_app command is pushed to each of those devices.

// Template installs on a freshly enrolled device go out before anything else.
const ENROLLMENT_PRIORITY = 10;
const SYNC_PRIORITY = 5;

// Loaded lazily: routes/applications.js holds the shared install logic.
function applicationsRouter() {
  return require("../routes/applications");
}

async function enrolledDevices(orgId) {
  const r = await pool.query(
    "SELECT * FROM devices WHERE organization_id = $1 AND fcm_token IS NOT NULL ORDER BY id",
    [orgId]
  );
  return r.rows;
}

async function linkedOrganizations(templateId) {
  const r = await pool.query(
    "SELECT id, name FROM organizations WHERE policy_template_id = $1 AND COALESCE(status, 'active') <> 'inactive' ORDER BY name",
    [templateId]
  );
  return r.rows;
}

async function templateApps(templateId) {
  if (!templateId) return [];
  const r = await pool.query(
    `SELECT id, template_id, app_name, package_name, version_name, version_code, file_size_bytes, uploaded_at
     FROM policy_template_apps WHERE template_id = $1 ORDER BY app_name`,
    [templateId]
  );
  return r.rows;
}

async function recordAssignment(applicationId, deviceId, userId) {
  await pool.query(
    `INSERT INTO application_assignments (application_id, device_id, assigned_by)
     SELECT $1, $2, $3 WHERE NOT EXISTS (
       SELECT 1 FROM application_assignments WHERE application_id = $1 AND device_id = $2)`,
    [applicationId, deviceId, userId || null]
  );
}

// Creates / takes over the organization's application + package rows for one
// template app. Returns { application, pkg }.
async function upsertOrgApplication(orgId, tplApp) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    const existing = await client.query(
      "SELECT * FROM applications WHERE organization_id = $1 AND package_name = $2 ORDER BY id LIMIT 1",
      [orgId, tplApp.package_name]
    );
    let application;
    if (existing.rows[0]) {
      // The organization already had this package — the template now manages it.
      const r = await client.query(
        `UPDATE applications SET name = $1, version = $2, install_type = 'Locked', status = 'active',
                template_app_id = $3, updated_at = NOW()
         WHERE id = $4 RETURNING *`,
        [tplApp.app_name, tplApp.version_name, tplApp.id, existing.rows[0].id]
      );
      application = r.rows[0];
    } else {
      const r = await client.query(
        `INSERT INTO applications (organization_id, name, package_name, version, category, install_type, status, template_app_id)
         VALUES ($1, $2, $3, $4, 'Enterprise', 'Locked', 'active', $5) RETURNING *`,
        [orgId, tplApp.app_name, tplApp.package_name, tplApp.version_name, tplApp.id]
      );
      application = r.rows[0];
    }

    // Point the newest package row at the template's APK (install history
    // stays attached to it); create one if the organization has none.
    const pkgRes = await client.query(
      `UPDATE app_packages SET app_name = $1, version_name = $2, file_size_bytes = $3,
              template_app_id = $4, apk_data = NULL, uploaded_at = NOW()
       WHERE id = (SELECT id FROM app_packages WHERE organization_id = $5 AND package_name = $6 ORDER BY uploaded_at DESC LIMIT 1)
       RETURNING id, organization_id, app_name, package_name, version_name, file_size_bytes, uploaded_at`,
      [tplApp.app_name, tplApp.version_name, tplApp.file_size_bytes, tplApp.id, orgId, tplApp.package_name]
    );
    let pkg = pkgRes.rows[0];
    if (!pkg) {
      const ins = await client.query(
        `INSERT INTO app_packages (organization_id, app_name, package_name, version_name, file_size_bytes, apk_data, template_app_id)
         VALUES ($1, $2, $3, $4, $5, NULL, $6)
         RETURNING id, organization_id, app_name, package_name, version_name, file_size_bytes, uploaded_at`,
        [orgId, tplApp.app_name, tplApp.package_name, tplApp.version_name, tplApp.file_size_bytes, tplApp.id]
      );
      pkg = ins.rows[0];
    }

    await client.query("COMMIT");
    return { application, pkg };
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

// Assigns the app to each device and pushes the silent install.
async function installOnDevices(application, pkg, devices, userId, req, { priority = SYNC_PRIORITY, inProgressMinutes = 10 } = {}) {
  const summary = { installs_sent: 0, already_installed: 0, unreachable: 0 };
  const { pushInstall } = applicationsRouter();
  for (const device of devices) {
    await recordAssignment(application.id, device.id, userId);
    const r = await pushInstall(application, pkg, device, userId, req, { priority, inProgressMinutes });
    if (r.ok) summary.installs_sent++;
    else if (r.already) summary.already_installed++;
    else summary.unreachable++;
  }
  return summary;
}

// Syncs one template app into one organization and installs it on every enrolled device.
async function syncTemplateAppToOrg(orgId, tplApp, userId, req) {
  const { application, pkg } = await upsertOrgApplication(orgId, tplApp);
  const devices = await enrolledDevices(orgId);
  const summary = await installOnDevices(application, pkg, devices, userId, req);
  await logAudit({
    userId, organizationId: orgId, action: "template_app_synced", status: "success", req,
    details: `${tplApp.package_name} — install sent to ${summary.installs_sent}/${devices.length} device(s)`,
  });
  return { devices: devices.length, ...summary };
}

async function sendUninstall(device, packageName, userId) {
  const log = await pool.query(
    `INSERT INTO commands (device_id, command_type, issued_by, status) VALUES ($1, 'uninstall_app', $2, 'pending') RETURNING id`,
    [device.id, userId || null]
  );
  try {
    await admin.messaging().send({
      token: device.fcm_token,
      android: { priority: "high" },
      data: { command: "uninstall_app", command_id: String(log.rows[0].id), package_name: packageName },
    });
    await pool.query("UPDATE commands SET status = 'sent' WHERE id = $1", [log.rows[0].id]);
    return true;
  } catch (err) {
    await pool.query("UPDATE commands SET status = 'failed', error_message = $1 WHERE id = $2", [err.message, log.rows[0].id]);
    return false;
  }
}

// Removes a template-managed application from its organization: silent
// uninstall on every device that has it (installed or assigned), then the
// application, its assignments and its package rows are deleted.
async function removeOrgApplication(application, userId, req) {
  const devicesRes = await pool.query(
    `SELECT DISTINCT dv.* FROM devices dv
     WHERE dv.organization_id = $1 AND dv.fcm_token IS NOT NULL
       AND (EXISTS (SELECT 1 FROM device_apps da WHERE da.device_id = dv.id AND da.package_name = $2)
         OR EXISTS (SELECT 1 FROM application_assignments aa WHERE aa.device_id = dv.id AND aa.application_id = $3))`,
    [application.organization_id, application.package_name, application.id]
  );
  let uninstallsSent = 0;
  for (const device of devicesRes.rows) {
    if (await sendUninstall(device, application.package_name, userId)) uninstallsSent++;
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("DELETE FROM application_assignments WHERE application_id = $1", [application.id]);
    await client.query(
      `UPDATE commands SET package_id = NULL
       WHERE package_id IN (SELECT id FROM app_packages WHERE organization_id = $1 AND package_name = $2)`,
      [application.organization_id, application.package_name]
    );
    await client.query("DELETE FROM app_packages WHERE organization_id = $1 AND package_name = $2", [application.organization_id, application.package_name]);
    await client.query("DELETE FROM applications WHERE id = $1", [application.id]);
    await client.query("COMMIT");
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }

  await logAudit({
    userId, organizationId: application.organization_id, action: "template_app_removed", status: "success", req,
    details: `${application.package_name} — uninstall sent to ${uninstallsSent}/${devicesRes.rows.length} device(s)`,
  });
  return { devices: devicesRes.rows.length, uninstalls_sent: uninstallsSent };
}

// ---------------------------------------------------------------------------
// Template edited by the Super Admin
// ---------------------------------------------------------------------------

// New APK added to a template -> every linked organization gets it.
async function propagateAppAdded(tplApp, userId, req) {
  const orgs = await linkedOrganizations(tplApp.template_id);
  const totals = { organizations: orgs.length, devices: 0, installs_sent: 0 };
  for (const org of orgs) {
    const r = await syncTemplateAppToOrg(org.id, tplApp, userId, req);
    totals.devices += r.devices;
    totals.installs_sent += r.installs_sent;
  }
  return totals;
}

// APK removed from a template -> removed (and uninstalled) everywhere it was synced.
// Must run BEFORE the policy_template_apps row is deleted.
async function propagateAppRemoved(tplApp, userId, req) {
  const apps = await pool.query("SELECT * FROM applications WHERE template_app_id = $1", [tplApp.id]);
  const totals = { organizations: apps.rows.length, devices: 0, uninstalls_sent: 0 };
  for (const application of apps.rows) {
    const r = await removeOrgApplication(application, userId, req);
    totals.devices += r.devices;
    totals.uninstalls_sent += r.uninstalls_sent;
  }
  return totals;
}

// ---------------------------------------------------------------------------
// Organization's template assigned / changed / removed
// ---------------------------------------------------------------------------

// Call after organizations.policy_template_id has been updated.
// Apps of the old template that the new one doesn't contain are removed and
// uninstalled; every app of the new template is synced and installed.
async function switchOrganizationTemplate(orgId, oldTemplateId, newTemplateId, userId, req) {
  const newApps = await templateApps(newTemplateId);
  const keep = new Set(newApps.map((a) => a.package_name));
  const summary = { removed: 0, synced: 0, uninstalls_sent: 0, installs_sent: 0 };

  const managed = await pool.query(
    "SELECT * FROM applications WHERE organization_id = $1 AND template_app_id IS NOT NULL",
    [orgId]
  );
  for (const application of managed.rows) {
    if (keep.has(application.package_name)) continue; // re-linked below
    const r = await removeOrgApplication(application, userId, req);
    summary.removed++;
    summary.uninstalls_sent += r.uninstalls_sent;
  }

  for (const tplApp of newApps) {
    const r = await syncTemplateAppToOrg(orgId, tplApp, userId, req);
    summary.synced++;
    summary.installs_sent += r.installs_sent;
  }

  await logAudit({
    userId, organizationId: orgId, action: "organization_policy_template_changed", status: "success", req,
    details: `template ${oldTemplateId || "none"} -> ${newTemplateId || "none"} (${summary.synced} app(s) synced, ${summary.removed} removed)`,
  });
  return summary;
}

// ---------------------------------------------------------------------------
// Device enrollment (Bulk Enroll QR -> /api/devices/confirm, and again at
// /api/agent/provisioning/complete): every app of the organization's template
// is assigned and installed at top priority.
// ---------------------------------------------------------------------------
async function installTemplateAppsOnDevice(device, req, { inProgressMinutes = 10 } = {}) {
  if (!device || !device.organization_id || !device.fcm_token) return { installs_sent: 0, apps: 0 };
  const orgRes = await pool.query("SELECT policy_template_id FROM organizations WHERE id = $1", [device.organization_id]);
  const templateId = orgRes.rows[0] && orgRes.rows[0].policy_template_id;
  if (!templateId) return { installs_sent: 0, apps: 0 };

  const { latestPackage } = applicationsRouter();
  const tplApps = await templateApps(templateId);
  let sent = 0;
  for (const tplApp of tplApps) {
    let appRes = await pool.query(
      "SELECT * FROM applications WHERE organization_id = $1 AND template_app_id = $2 LIMIT 1",
      [device.organization_id, tplApp.id]
    );
    let application = appRes.rows[0];
    let pkg = application ? await latestPackage(application) : null;
    if (!application || !pkg) {
      // Not synced yet (e.g. template assigned before this feature's migration) — do it now.
      ({ application, pkg } = await upsertOrgApplication(device.organization_id, tplApp));
    }
    const r = await installOnDevices(application, pkg, [device], null, req, { priority: ENROLLMENT_PRIORITY, inProgressMinutes });
    sent += r.installs_sent;
  }
  if (tplApps.length > 0) {
    await logAudit({
      organizationId: device.organization_id, action: "template_apps_enrollment_install", status: "success", req,
      details: `${deviceLabel(device)} — ${sent}/${tplApps.length} template app install(s) sent`, deviceId: device.id,
    });
  }
  return { installs_sent: sent, apps: tplApps.length };
}

module.exports = {
  ENROLLMENT_PRIORITY,
  templateApps,
  linkedOrganizations,
  syncTemplateAppToOrg,
  propagateAppAdded,
  propagateAppRemoved,
  switchOrganizationTemplate,
  installTemplateAppsOnDevice,
};
