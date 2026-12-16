-- Traffic collection per site: retention (five-minute and hourly sums), recording views into the audit and networks with a
-- special mode (do not store destinations / do not monitor at all) – flow.CONF_DEFAULTS, a missing key = the default.
ALTER TABLE site ADD COLUMN flow_conf jsonb NOT NULL DEFAULT '{}';
-- data cleanup from the UI (datacare): resolved alerts can be deleted
GRANT DELETE ON alert TO {app_role};
