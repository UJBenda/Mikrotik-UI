-- Map memory: the link-drop counters of the settled uplink (on the device and on the parent's port) at the time the
-- connection was last confirmed. A device moves in the map quickly only when one of them changed since – a device
-- cannot appear elsewhere while its uplink never went down.
-- downs_at = when a changed counter was first seen while the connection still looked the same: the old baseline is kept
-- for half an hour, because the other end of a replugged cable may report the new neighbour one inventory later.
ALTER TABLE infra_state ADD COLUMN uplink_downs integer, ADD COLUMN parent_downs integer, ADD COLUMN downs_at timestamptz;
