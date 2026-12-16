-- LACP on managed devices: bonds are part of the device intent (the reconcile creates and removes them).
-- [{name, ports: [port, …], mode: trunk|access|hybrid, vlan, tagged, lacp_rate, hash}]
ALTER TABLE device_intent ADD COLUMN bonds jsonb NOT NULL DEFAULT '[]';
