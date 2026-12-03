-- Security hardening (run once in the Supabase SQL editor BEFORE deploying the new backend)
-- Safe to run more than once.

-- 1) Per-device secret token for the Android agent (only the SHA-256 hash is stored).
ALTER TABLE devices ADD COLUMN IF NOT EXISTS device_token_hash TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS devices_device_token_hash_key
  ON devices (device_token_hash) WHERE device_token_hash IS NOT NULL;

-- 2) Lockout after repeated wrong passwords on the employee (agent) login.
ALTER TABLE employees ADD COLUMN IF NOT EXISTS failed_login_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE employees ADD COLUMN IF NOT EXISTS locked_until TIMESTAMPTZ;

-- 3) Faster lookups used by the new checks.
CREATE INDEX IF NOT EXISTS sessions_refresh_token_idx ON sessions (refresh_token);
CREATE INDEX IF NOT EXISTS employee_sessions_refresh_token_idx ON employee_sessions (refresh_token);
