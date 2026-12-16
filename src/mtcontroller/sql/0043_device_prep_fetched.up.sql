-- Device preparation: when someone downloaded the script (file) or the device fetched it (one-line command).
ALTER TABLE device_prep ADD COLUMN fetched_at timestamptz;
