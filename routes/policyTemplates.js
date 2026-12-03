const express = require("express");
const fs = require("fs");
const os = require("os");
const multer = require("multer");
const pool = require("../config/db");
const requireAuth = require("../middleware/auth");
const requireSuperAdmin = require("../middleware/superAdmin");
const logAudit = require("../utils/auditLog");
const { readApkInfo } = require("../utils/apkInfo");
const { propagateAppAdded, propagateAppRemoved, linkedOrganizations } = require("../utils/policyTemplates");

// Super Admin Policy Templates: reusable APK bundles assigned to organizations.
// Every route here is Super Admin only.
const router = express.Router();
router.use(requireAuth, requireSuperAdmin);

// Same upload handling as the Organization Admin's Applications tab
// (temp file -> manifest read -> stored in the DB, temp file always removed).
const upload = multer({ dest: os.tmpdir(), limits: { fileSize: 150 * 1024 * 1024 } });

function removeTempFile(file) {
  if (file && file.path) fs.promises.unlink(file.path).catch(() => {});
}

function isValidPackage(pkg) {
  return /^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$/.test(pkg);
}

function isValidCode(code) {
  return typeof code === "string" && /^[A-Z0-9][A-Z0-9_-]{1,39}$/.test(code);
}

function cleanText(value, max) {
  if (value === undefined || value === null) return null;
  const s = String(value).trim();
  return s ? s.slice(0, max) : null;
}

const APP_COLUMNS = "id, template_id, app_name, package_name, version_name, version_code, file_size_bytes, uploaded_at";

async function loadTemplate(id) {
  if (!/^\d+$/.test(String(id))) return null;
  const r = await pool.query("SELECT * FROM policy_templates WHERE id = $1", [id]);
  return r.rows[0] || null;
}

// GET /api/policy-templates — list with app / organization counts
router.get("/", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT t.*,
              (SELECT COUNT(*) FROM policy_template_apps a WHERE a.template_id = t.id)::int AS app_count,
              (SELECT COALESCE(SUM(a.file_size_bytes), 0) FROM policy_template_apps a WHERE a.template_id = t.id)::bigint AS total_size_bytes,
              (SELECT COUNT(*) FROM organizations o WHERE o.policy_template_id = t.id AND COALESCE(o.status, 'active') <> 'inactive')::int AS organization_count,
              COALESCE((SELECT json_agg(json_build_object('id', o.id, 'name', o.name) ORDER BY o.name)
                          FROM organizations o WHERE o.policy_template_id = t.id AND COALESCE(o.status, 'active') <> 'inactive'), '[]') AS organizations
       FROM policy_templates t
       ORDER BY t.name`
    );
    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// GET /api/policy-templates/:id — template with its APKs and linked organizations
router.get("/:id", async (req, res) => {
  try {
    const template = await loadTemplate(req.params.id);
    if (!template) return res.status(404).json({ error: "Policy template not found" });
    const apps = await pool.query(`SELECT ${APP_COLUMNS} FROM policy_template_apps WHERE template_id = $1 ORDER BY app_name`, [template.id]);
    const organizations = await linkedOrganizations(template.id);
    res.json({ ...template, apps: apps.rows, organizations });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

function validateFields(body, { partial = false } = {}) {
  const name = cleanText(body.name, 150);
  const code = body.code !== undefined ? String(body.code || "").trim().toUpperCase() : undefined;
  if (!partial || body.name !== undefined) {
    if (!name || name.length < 3) return { error: "Template name is required (at least 3 characters)" };
  }
  if (!partial || body.code !== undefined) {
    if (!isValidCode(code)) return { error: "Template code must be 2-40 characters: A-Z, 0-9, '-' or '_' (e.g. EDU-01)" };
  }
  return {
    values: {
      name,
      code,
      industry: cleanText(body.industry, 100),
      description: cleanText(body.description, 2000),
    },
  };
}

// POST /api/policy-templates   { name, code, industry, description }
// APKs are added afterwards, one per request, via POST /:id/apps.
router.post("/", async (req, res) => {
  try {
    const { error, values } = validateFields(req.body || {});
    if (error) return res.status(400).json({ error });

    const dup = await pool.query("SELECT 1 FROM policy_templates WHERE UPPER(code) = $1", [values.code]);
    if (dup.rows.length > 0) return res.status(409).json({ error: "A policy template with this code already exists" });

    const result = await pool.query(
      `INSERT INTO policy_templates (name, code, industry, description, created_by)
       VALUES ($1, $2, $3, $4, $5) RETURNING *`,
      [values.name, values.code, values.industry, values.description, req.user.id]
    );
    await logAudit({ userId: req.user.id, action: "policy_template_created", status: "success", req, details: `${values.code} — ${values.name}` });
    res.status(201).json({ message: "Policy template created", template: result.rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// PUT /api/policy-templates/:id   { name?, code?, industry?, description? }
router.put("/:id", async (req, res) => {
  try {
    const template = await loadTemplate(req.params.id);
    if (!template) return res.status(404).json({ error: "Policy template not found" });

    const body = req.body || {};
    const { error, values } = validateFields(body, { partial: true });
    if (error) return res.status(400).json({ error });

    if (values.code) {
      const dup = await pool.query("SELECT 1 FROM policy_templates WHERE UPPER(code) = $1 AND id <> $2", [values.code, template.id]);
      if (dup.rows.length > 0) return res.status(409).json({ error: "A policy template with this code already exists" });
    }

    const result = await pool.query(
      `UPDATE policy_templates SET
         name = COALESCE($1, name),
         code = COALESCE($2, code),
         industry = CASE WHEN $3::boolean THEN $4 ELSE industry END,
         description = CASE WHEN $5::boolean THEN $6 ELSE description END,
         updated_at = NOW()
       WHERE id = $7 RETURNING *`,
      [
        values.name, values.code || null,
        body.industry !== undefined, values.industry,
        body.description !== undefined, values.description,
        template.id,
      ]
    );
    await logAudit({ userId: req.user.id, action: "policy_template_updated", status: "success", req, details: result.rows[0].code });
    res.json({ message: "Policy template updated", template: result.rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// DELETE /api/policy-templates/:id
// Refused while any organization still uses the template.
router.delete("/:id", async (req, res) => {
  try {
    const template = await loadTemplate(req.params.id);
    if (!template) return res.status(404).json({ error: "Policy template not found" });

    const orgs = await linkedOrganizations(template.id);
    if (orgs.length > 0) {
      return res.status(409).json({
        error: `This policy template is currently assigned to ${orgs.length} organization${orgs.length === 1 ? "" : "s"}. Remove it from ${orgs.length === 1 ? "that organization" : "those organizations"} (Organization -> Edit -> Policy Template: "No Policy Template") before deleting it.`,
        in_use: true,
        organizations: orgs,
      });
    }

    // Deleted ('inactive') organizations may still point at it — just unlink them.
    // Their synced apps stay as ordinary apps (template_app_id -> NULL via FK).
    await pool.query("UPDATE organizations SET policy_template_id = NULL WHERE policy_template_id = $1", [template.id]);
    await pool.query("DELETE FROM policy_templates WHERE id = $1", [template.id]);

    await logAudit({ userId: req.user.id, action: "policy_template_deleted", status: "success", req, details: `${template.code} — ${template.name}` });
    res.json({ message: "Policy template deleted" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

// POST /api/policy-templates/:id/apps   (multipart: apk, app_name?)
// Package name / version / size are read from the APK manifest. The app is
// then synced (Locked) to every organization using this template and a silent
// install is pushed to all of their enrolled devices.
router.post("/:id/apps", upload.single("apk"), async (req, res) => {
  try {
    const template = await loadTemplate(req.params.id);
    if (!template) return res.status(404).json({ error: "Policy template not found" });
    if (!req.file) return res.status(400).json({ error: "APK file is required" });

    let info;
    try {
      info = await readApkInfo(req.file.path);
    } catch (err) {
      return res.status(400).json({ error: `Could not read "${req.file.originalname}" — please upload a valid .apk` });
    }
    if (!info.packageName || !isValidPackage(info.packageName)) {
      return res.status(400).json({ error: `Could not read a package name from "${req.file.originalname}"` });
    }

    const dup = await pool.query("SELECT 1 FROM policy_template_apps WHERE template_id = $1 AND package_name = $2", [template.id, info.packageName]);
    if (dup.rows.length > 0) {
      return res.status(409).json({ error: `${info.packageName} is already in this template — remove it first to replace it` });
    }

    const appName = cleanText(req.body.app_name, 150) || req.file.originalname.replace(/\.apk$/i, "").slice(0, 150) || info.packageName;
    const apkData = await fs.promises.readFile(req.file.path);
    const inserted = await pool.query(
      `INSERT INTO policy_template_apps (template_id, app_name, package_name, version_name, version_code, file_size_bytes, apk_data, uploaded_by)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING ${APP_COLUMNS}`,
      [template.id, appName, info.packageName, info.versionName || null, info.versionCode || null, req.file.size, apkData, req.user.id]
    );
    const tplApp = inserted.rows[0];
    await pool.query("UPDATE policy_templates SET updated_at = NOW() WHERE id = $1", [template.id]);
    await logAudit({ userId: req.user.id, action: "policy_template_app_added", status: "success", req, details: `${template.code}: ${tplApp.package_name}` });

    const sync = await propagateAppAdded(tplApp, req.user.id, req);
    res.status(201).json({
      message: sync.organizations === 0
        ? `${tplApp.app_name} added`
        : `${tplApp.app_name} added — synced to ${sync.organizations} organization(s), install sent to ${sync.installs_sent} device(s)`,
      app: tplApp,
      sync,
    });
  } catch (err) {
    console.error(err);
    if (err.code === "LIMIT_FILE_SIZE") return res.status(413).json({ error: "APK is too large (max 150MB)" });
    if (err.code === "23505") return res.status(409).json({ error: "This package is already in the template" });
    res.status(500).json({ error: "Server error" });
  } finally {
    removeTempFile(req.file);
  }
});

// DELETE /api/policy-templates/:id/apps/:appId
// Removes the app from every organization using this template and sends a
// silent uninstall to their devices, then deletes it from the template.
router.delete("/:id/apps/:appId", async (req, res) => {
  try {
    const template = await loadTemplate(req.params.id);
    if (!template) return res.status(404).json({ error: "Policy template not found" });
    if (!/^\d+$/.test(String(req.params.appId))) return res.status(404).json({ error: "Template app not found" });

    const r = await pool.query(`SELECT ${APP_COLUMNS} FROM policy_template_apps WHERE id = $1 AND template_id = $2`, [req.params.appId, template.id]);
    const tplApp = r.rows[0];
    if (!tplApp) return res.status(404).json({ error: "Template app not found" });

    const sync = await propagateAppRemoved(tplApp, req.user.id, req);
    await pool.query("DELETE FROM policy_template_apps WHERE id = $1", [tplApp.id]);
    await pool.query("UPDATE policy_templates SET updated_at = NOW() WHERE id = $1", [template.id]);
    await logAudit({ userId: req.user.id, action: "policy_template_app_removed", status: "success", req, details: `${template.code}: ${tplApp.package_name}` });

    res.json({
      message: sync.organizations === 0
        ? `${tplApp.app_name} removed`
        : `${tplApp.app_name} removed — uninstall sent to ${sync.uninstalls_sent} device(s) in ${sync.organizations} organization(s)`,
      sync,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

module.exports = router;
