-- Emergency access: one port of a managed switch that the controller keeps as an access port in the management
-- network and never changes (port editor, bulk changes, profiles, LACP). Stored under the current port name,
-- like the port exceptions. NULL = the device has no such port.
ALTER TABLE device_intent ADD COLUMN mng_port varchar(64) CHECK (mng_port ~ '^[A-Za-z0-9._+-]{1,64}$');
