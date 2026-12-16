-- Notification targets managed in the administration (System → Notifications). Formerly they were only in config.toml ([[notify]]);
-- those still apply and are visible in the UI read-only. This is not tenant data: it is managed by the operator
-- (superadmin). Secrets (bot token, webhook URL, SMTP password) only encrypted – SecretBox, context
-- notify_target:<id>. config = url, chat_id, thread_id, mail_from, mail_to, min_severity, language, tenants.
CREATE TABLE notify_target (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind        varchar(20) NOT NULL CHECK (kind IN ('telegram', 'slack', 'nextcloud_talk', 'json', 'email')),
    name        varchar(60) NOT NULL UNIQUE,
    enabled     boolean NOT NULL DEFAULT true,
    config      jsonb NOT NULL DEFAULT '{}',
    wrapped_key bytea,
    ciphertext  bytea,
    key_version integer NOT NULL DEFAULT 1,
    status      jsonb NOT NULL DEFAULT '{}',
    created_by  uuid REFERENCES app_user(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    CHECK ((wrapped_key IS NULL) = (ciphertext IS NULL))
);
ALTER TABLE notify_target ENABLE ROW LEVEL SECURITY;
ALTER TABLE notify_target FORCE ROW LEVEL SECURITY;
CREATE POLICY operator_only ON notify_target USING (mtc_is_operator()) WITH CHECK (mtc_is_operator());
GRANT SELECT, INSERT, UPDATE, DELETE ON notify_target TO {app_role};
