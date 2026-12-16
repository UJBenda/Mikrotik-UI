-- When the last full inventory ran (including the slow sections – service settings, users, firewall…).
-- Between full ones only the fast-changing sections are read, so the inventory does not burden weak devices.
ALTER TABLE device ADD COLUMN inventory_full_at timestamptz;
