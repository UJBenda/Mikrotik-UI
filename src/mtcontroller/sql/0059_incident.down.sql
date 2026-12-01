ALTER TABLE site DROP COLUMN incident_conf;
ALTER TABLE alert DROP COLUMN incident_quiet;
ALTER TABLE alert DROP COLUMN incident_role;
ALTER TABLE alert DROP COLUMN incident_id;
DROP TABLE incident;
