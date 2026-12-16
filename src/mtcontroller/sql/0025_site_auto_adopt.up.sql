-- Automatic adoption: a device reported into a site (token / site key) is approved by itself with a role
-- by model. Off by default – the admin turns it on at the site. A column of the site table (RLS unchanged).
ALTER TABLE site ADD COLUMN auto_adopt boolean NOT NULL DEFAULT false;
