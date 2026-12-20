ALTER TABLE site DROP COLUMN ros_accounts;
DROP TABLE ros_account_device;
DROP TABLE ros_account_tenant;
DROP TABLE ros_account;
DELETE FROM system_setting WHERE key = 'ros_accounts';
