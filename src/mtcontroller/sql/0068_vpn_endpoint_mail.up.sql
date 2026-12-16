-- VPN (mockup 46): connect address (DDNS via IP Cloud / name / IP), external port test, client e-mail
-- and an invitation by e-mail, optional key rotation after N days.
ALTER TABLE vpn_server ADD COLUMN endpoint_mode varchar(4) NOT NULL DEFAULT 'name' CHECK (endpoint_mode IN ('ddns', 'name', 'ip'));
-- the e-mail notification target (name) invitations go through; empty = the first e-mail target
ALTER TABLE vpn_server ADD COLUMN mail_via varchar(60) NOT NULL DEFAULT '';
-- the last result of the external port test (when, who, results per address)
ALTER TABLE vpn_server ADD COLUMN port_test jsonb;

ALTER TABLE vpn_client ADD COLUMN email varchar(254);
ALTER TABLE vpn_client ADD COLUMN rotate_days integer CHECK (rotate_days BETWEEN 30 AND 730);

ALTER TABLE vpn_invite ADD COLUMN email varchar(254);
ALTER TABLE vpn_invite ADD COLUMN rotate_days integer CHECK (rotate_days BETWEEN 30 AND 730);
ALTER TABLE vpn_invite ADD COLUMN mailed_at timestamptz;
ALTER TABLE vpn_invite ADD COLUMN mail_error varchar(300);
-- automatic key rotation: the code is not sent by e-mail – it is encrypted (SecretBox, context bound to the invitation)
-- and the admin sees it in the UI (recorded in the audit)
ALTER TABLE vpn_invite ADD COLUMN code_enc bytea;
ALTER TABLE vpn_invite ADD COLUMN code_kv integer;
ALTER TABLE vpn_invite ADD COLUMN auto boolean NOT NULL DEFAULT false;

-- existing servers with an IP address as the connect address
UPDATE vpn_server SET endpoint_mode = 'ip' WHERE endpoint ~ '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$';
