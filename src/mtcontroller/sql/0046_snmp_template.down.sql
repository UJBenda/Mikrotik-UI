DELETE FROM ext_device WHERE kind = 'snmp';
ALTER TABLE ext_device DROP CONSTRAINT ext_device_kind_fields;
ALTER TABLE ext_device DROP COLUMN template_id;
ALTER TABLE ext_device DROP COLUMN snmp_version;
ALTER TABLE ext_device ALTER COLUMN cert_fp SET NOT NULL;
ALTER TABLE ext_device ALTER COLUMN username SET NOT NULL;
ALTER TABLE ext_device DROP CONSTRAINT ext_device_kind_check;
ALTER TABLE ext_device ADD CONSTRAINT ext_device_kind_check CHECK (kind IN ('airos'));
DROP TABLE snmp_template;
