-- Device policy assignment audit trail.
-- device_policies = what is assigned right now; device_policy_history = every
-- assign / unassign ever made, shown on Device Details -> Policy -> Assignment history.
-- (Also created automatically on server start by utils/ensureSchema.js.)

CREATE TABLE IF NOT EXISTS device_policy_history (
    id SERIAL PRIMARY KEY,
    device_id INT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    policy_id INT,                 -- no FK: the entry survives policy deletion
    policy_name VARCHAR(200),      -- name snapshot at the time of the event
    action VARCHAR(20) NOT NULL,   -- 'assigned' | 'unassigned'
    performed_by INT,              -- users.id (NULL = system / enrollment)
    source VARCHAR(40),            -- device | department | enrollment | policy_unassign_all | department_change | backfill
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_device_policy_history_device
    ON device_policy_history (device_id, created_at DESC);

-- Backfill existing assignments
INSERT INTO device_policy_history (device_id, policy_id, policy_name, action, source, created_at)
SELECT dp.device_id, dp.policy_id, p.name, 'assigned', 'backfill', COALESCE(dp.assigned_at, NOW())
  FROM device_policies dp JOIN policies p ON p.id = dp.policy_id
 WHERE NOT EXISTS (SELECT 1 FROM device_policy_history h
                    WHERE h.device_id = dp.device_id AND h.policy_id = dp.policy_id);
