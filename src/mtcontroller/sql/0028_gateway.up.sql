-- Managed gateway: the PPPoE (WAN) password as a device secret. The gateway settings are in site_policy (module gateway).
ALTER TYPE secret_kind ADD VALUE IF NOT EXISTS 'wan_password';
