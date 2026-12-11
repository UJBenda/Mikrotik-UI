-- VPN (maketa 46): adresa pro připojení (DDNS přes IP Cloud / jméno / IP), test portu zvenku, e-mail klienta
-- a pozvánka e-mailem, volitelná výměna klíče po N dnech.
ALTER TABLE vpn_server ADD COLUMN endpoint_mode varchar(4) NOT NULL DEFAULT 'name' CHECK (endpoint_mode IN ('ddns', 'name', 'ip'));
-- e-mailový cíl notifikací (jméno), přes který jdou pozvánky; prázdné = první e-mailový cíl
ALTER TABLE vpn_server ADD COLUMN mail_via varchar(60) NOT NULL DEFAULT '';
-- poslední výsledek testu portu zvenku (kdy, kdo, výsledky po adresách)
ALTER TABLE vpn_server ADD COLUMN port_test jsonb;

ALTER TABLE vpn_client ADD COLUMN email varchar(254);
ALTER TABLE vpn_client ADD COLUMN rotate_days integer CHECK (rotate_days BETWEEN 30 AND 730);

ALTER TABLE vpn_invite ADD COLUMN email varchar(254);
ALTER TABLE vpn_invite ADD COLUMN rotate_days integer CHECK (rotate_days BETWEEN 30 AND 730);
ALTER TABLE vpn_invite ADD COLUMN mailed_at timestamptz;
ALTER TABLE vpn_invite ADD COLUMN mail_error varchar(300);
-- automatická výměna klíče: kód se e-mailem neposílá – je zašifrovaný (SecretBox, kontext vázaný na pozvánku)
-- a správce ho uvidí v rozhraní (zápis do auditu)
ALTER TABLE vpn_invite ADD COLUMN code_enc bytea;
ALTER TABLE vpn_invite ADD COLUMN code_kv integer;
ALTER TABLE vpn_invite ADD COLUMN auto boolean NOT NULL DEFAULT false;

-- dosavadní servery s IP adresou jako adresou pro připojení
UPDATE vpn_server SET endpoint_mode = 'ip' WHERE endpoint ~ '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$';
