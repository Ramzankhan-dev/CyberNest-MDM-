-- 035 — Unique Device Name (assigned via Pre-Approved Devices) used as the
-- primary human-readable device identifier across the whole system.
--
--   * pre_approved_devices.device_name is unique per organization
--     (case-insensitive, trimmed).
--   * devices.device_name stores the name of the pre-approved record the
--     device was enrolled with (also set on pending QR codes), backfilled here
--     for existing rows.
--   * Two ENROLLED devices of one organization can never share a name.
--     (Pending QR codes of the same pre-approved device carry the same name
--     until one of them is used, so they are excluded from that index.)
--   * audit_logs.device_id links an event to its device so Audit Logs can show
--     the device name.
--
-- Idempotent: safe to run more than once. Run in the Supabase SQL Editor
-- BEFORE deploying the backend that uses it.

BEGIN;

-- 1. Columns ------------------------------------------------------------------
ALTER TABLE devices ADD COLUMN IF NOT EXISTS device_name VARCHAR(100);
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS device_id INT;
CREATE INDEX IF NOT EXISTS idx_audit_logs_device_id ON audit_logs (device_id);

-- 2. Normalize existing names (trim + collapse inner spaces) -----------------
UPDATE pre_approved_devices
   SET device_name = regexp_replace(TRIM(device_name), '\s+', ' ', 'g')
 WHERE device_name IS DISTINCT FROM regexp_replace(TRIM(device_name), '\s+', ' ', 'g');

-- 3. Existing duplicate names inside one organization get a " (2)", " (3)" ...
--    suffix (oldest record keeps its name), otherwise the unique index below
--    cannot be created. Re-running finds no duplicates and changes nothing.
WITH ranked AS (
  SELECT id, device_name,
         ROW_NUMBER() OVER (PARTITION BY org_id, LOWER(TRIM(device_name)) ORDER BY created_at NULLS LAST, id) AS rn
    FROM pre_approved_devices
)
UPDATE pre_approved_devices p
   SET device_name = LEFT(r.device_name, 92) || ' (' || r.rn || ')'
  FROM ranked r
 WHERE p.id = r.id AND r.rn > 1;

-- 4. Unique device name per organization (case-insensitive, trimmed) ---------
CREATE UNIQUE INDEX IF NOT EXISTS uq_pre_approved_devices_name
  ON pre_approved_devices (org_id, LOWER(TRIM(device_name)));

-- 5. Backfill devices.device_name from the linked pre-approved record --------
--    a) the device that is enrolled with it
UPDATE devices d
   SET device_name = p.device_name
  FROM pre_approved_devices p
 WHERE p.enrolled_device_id = d.id
   AND d.device_name IS DISTINCT FROM p.device_name;

--    b) pending (not yet used) QR codes bound to it
UPDATE devices d
   SET device_name = p.device_name
  FROM pre_approved_devices p
 WHERE d.pre_approved_device_id = p.id
   AND d.device_token_hash IS NULL
   AND d.device_name IS DISTINCT FROM p.device_name;

-- 6. No two enrolled devices of one organization share a name ----------------
--    (an enrolled device is one that has received its device token)
CREATE UNIQUE INDEX IF NOT EXISTS uq_devices_device_name
  ON devices (organization_id, LOWER(TRIM(device_name)))
  WHERE device_name IS NOT NULL AND device_token_hash IS NOT NULL;

COMMIT;
