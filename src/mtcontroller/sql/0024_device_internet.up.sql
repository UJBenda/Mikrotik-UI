-- Isolation of managed devices (local mode): without an exception the device itself may go only to the controller
-- and to private networks. The exception "Allow internet access" is in the device intent.
ALTER TABLE device_intent ADD COLUMN internet boolean NOT NULL DEFAULT false;
