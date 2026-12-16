-- Polling intervals per site: port traffic (a light query only for interface counters) separately from the inventory.
-- The default 5 minutes for both = the behaviour as before (traffic is read with the inventory, no extra query).
ALTER TABLE site ADD COLUMN poll_traffic_s integer NOT NULL DEFAULT 300 CHECK (poll_traffic_s BETWEEN 30 AND 900);
ALTER TABLE site ADD COLUMN poll_inventory_min integer NOT NULL DEFAULT 5 CHECK (poll_inventory_min BETWEEN 2 AND 60);
-- Polling load: how long the last read took; traffic_slow_until = more frequent traffic polling is temporarily
-- turned off for the device because it is busy or answers slowly.
ALTER TABLE device ADD COLUMN traffic_at timestamptz;
ALTER TABLE device ADD COLUMN traffic_ms integer;
ALTER TABLE device ADD COLUMN inventory_ms integer;
ALTER TABLE device ADD COLUMN traffic_slow_until timestamptz;
ALTER TABLE device ADD COLUMN traffic_slow_why varchar(200);
