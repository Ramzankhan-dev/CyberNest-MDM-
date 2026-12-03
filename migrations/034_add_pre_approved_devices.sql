-- 034 — Organization Admin Pre-Approved Devices (hardware-verified QR enrollment)
--
-- The Organization Admin registers company-owned phones (name + serial
-- number + optional IMEI). A QR enrollment token can be bound to one of them;
-- the phone that scans it must report the same serial number (and, if set,
-- the same IMEI on SIM slot 1 or 2) or enrollment is refused.
--
-- Idempotent: safe to run more than once. Run in the Supabase SQL Editor
-- BEFORE deploying the backend that uses it.

-- 1. Pre-approved devices ----------------------------------------------------
CREATE TABLE IF NOT EXISTS pre_approved_devices (
    id SERIAL PRIMARY KEY,
    org_id INT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    device_name VARCHAR(100) NOT NULL,
    serial_number VARCHAR(64) NOT NULL,
    imei VARCHAR(15),
    status VARCHAR(20) NOT NULL DEFAULT 'available',
    enrolled_device_id INT REFERENCES devices(id) ON DELETE SET NULL,
    enrolled_at TIMESTAMP,
    created_by INT REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMP DEFAULT NOW()
);

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_pre_approved_devices_status') THEN
    ALTER TABLE pre_approved_devices
      ADD CONSTRAINT chk_pre_approved_devices_status CHECK (status IN ('available', 'enrolled'));
  END IF;
END $$;

-- No duplicate serial number / IMEI inside one organization.
CREATE UNIQUE INDEX IF NOT EXISTS uq_pre_approved_devices_serial ON pre_approved_devices (org_id, UPPER(serial_number));
CREATE UNIQUE INDEX IF NOT EXISTS uq_pre_approved_devices_imei ON pre_approved_devices (org_id, imei) WHERE imei IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_pre_approved_devices_org_status ON pre_approved_devices (org_id, status);
CREATE INDEX IF NOT EXISTS idx_pre_approved_devices_enrolled ON pre_approved_devices (enrolled_device_id);

-- 2. Link enrollment tokens / devices to the pre-approved record ------------
-- (an enrollment token IS a devices row in 'pending' status until confirmed)
ALTER TABLE devices ADD COLUMN IF NOT EXISTS pre_approved_device_id INT;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_devices_pre_approved_device') THEN
    ALTER TABLE devices
      ADD CONSTRAINT fk_devices_pre_approved_device
      FOREIGN KEY (pre_approved_device_id) REFERENCES pre_approved_devices(id) ON DELETE SET NULL;
  END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_devices_pre_approved_device ON devices (pre_approved_device_id);

-- Hardware identity reported by the agent at enrollment.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS serial_number VARCHAR(64);
ALTER TABLE devices ADD COLUMN IF NOT EXISTS imei2 VARCHAR(15);

-- 3. A removed device makes its pre-approved record available again ---------
-- BEFORE DELETE so it runs before the enrolled_device_id foreign key is
-- cleared. Covers every way a device row is deleted (Devices tab remove,
-- duplicate-IMEI merge, organization cleanup).
CREATE OR REPLACE FUNCTION release_pre_approved_device() RETURNS trigger AS $$
BEGIN
  UPDATE pre_approved_devices
     SET status = 'available', enrolled_device_id = NULL, enrolled_at = NULL
   WHERE enrolled_device_id = OLD.id;
  RETURN OLD;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_devices_release_pre_approved ON devices;
CREATE TRIGGER trg_devices_release_pre_approved
  BEFORE DELETE ON devices
  FOR EACH ROW EXECUTE FUNCTION release_pre_approved_device();
