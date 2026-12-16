-- 0006: a device note (location, contact, …) – entered by the admin in the UI.
ALTER TABLE device ADD COLUMN note varchar(500) NOT NULL DEFAULT '';
