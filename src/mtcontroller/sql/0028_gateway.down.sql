-- PostgreSQL cannot remove the value 'wan_password' from the secret_kind enum; we delete the secrets
DELETE FROM device_secret WHERE kind::text = 'wan_password';
DELETE FROM site_policy WHERE module = 'gateway';
