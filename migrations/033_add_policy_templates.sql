-- 033 — Super Admin Policy Templates
--
-- A Policy Template is a reusable bundle of APKs that the Super Admin
-- assigns to organizations. Every APK of an organization's template is
-- synced into that organization's Applications as a "Locked" app, pushed
-- to all of its enrolled devices, and installed at top priority on every
-- newly enrolled device.
--
-- Idempotent: safe to run more than once. Run in the Supabase SQL Editor
-- BEFORE deploying the backend that uses it.

-- 1. Templates ---------------------------------------------------------------
CREATE TABLE IF NOT EXISTS policy_templates (
    id SERIAL PRIMARY KEY,
    name VARCHAR(150) NOT NULL,
    code VARCHAR(40) NOT NULL,
    industry VARCHAR(100),
    description TEXT,
    created_by INT REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_policy_templates_code ON policy_templates (UPPER(code));

-- 2. APKs that belong to a template -----------------------------------------
-- The APK bytes are stored ONCE here. Organizations reference them through
-- app_packages.template_app_id instead of keeping their own copy.
CREATE TABLE IF NOT EXISTS policy_template_apps (
    id SERIAL PRIMARY KEY,
    template_id INT NOT NULL REFERENCES policy_templates(id) ON DELETE CASCADE,
    app_name VARCHAR(150) NOT NULL,
    package_name VARCHAR(200) NOT NULL,
    version_name VARCHAR(50),
    version_code VARCHAR(30),
    file_size_bytes BIGINT,
    apk_data BYTEA NOT NULL,
    uploaded_by INT REFERENCES users(id) ON DELETE SET NULL,
    uploaded_at TIMESTAMP DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_policy_template_apps_pkg ON policy_template_apps (template_id, package_name);
CREATE INDEX IF NOT EXISTS idx_policy_template_apps_template ON policy_template_apps (template_id);

-- 3. Organization -> template link -------------------------------------------
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS policy_template_id INT;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_organizations_policy_template') THEN
    ALTER TABLE organizations
      ADD CONSTRAINT fk_organizations_policy_template
      FOREIGN KEY (policy_template_id) REFERENCES policy_templates(id) ON DELETE SET NULL;
  END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_organizations_policy_template ON organizations (policy_template_id);
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS policy_template_assigned_at TIMESTAMP;

-- 4. Tracking: which organization application came from which template app ---
ALTER TABLE applications ADD COLUMN IF NOT EXISTS template_app_id INT;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_applications_template_app') THEN
    ALTER TABLE applications
      ADD CONSTRAINT fk_applications_template_app
      FOREIGN KEY (template_app_id) REFERENCES policy_template_apps(id) ON DELETE SET NULL;
  END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_applications_template_app ON applications (template_app_id);

-- An organization's package row may point at the template's APK instead of
-- holding its own bytes, so apk_data becomes optional.
ALTER TABLE app_packages ADD COLUMN IF NOT EXISTS template_app_id INT;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_app_packages_template_app') THEN
    ALTER TABLE app_packages
      ADD CONSTRAINT fk_app_packages_template_app
      FOREIGN KEY (template_app_id) REFERENCES policy_template_apps(id) ON DELETE SET NULL;
  END IF;
END $$;
ALTER TABLE app_packages ALTER COLUMN apk_data DROP NOT NULL;
CREATE INDEX IF NOT EXISTS idx_app_packages_template_app ON app_packages (template_app_id);

-- 5. Command priority (template installs on enrollment are sent first) ------
ALTER TABLE commands ADD COLUMN IF NOT EXISTS priority SMALLINT DEFAULT 0;
