-- 0016: Wi-Fi – AP groups and multiple passwords per SSID (multi-passphrase, each password its own VLAN).
-- groups = ids of AP groups from the site intent where the SSID is broadcast ([] = all APs).
-- Multi-passphrase passwords only encrypted as one blob (SecretBox, context "ssid:<id>:ppsk");
-- ppsk_meta = names and VLANs of the passwords without the passwords (overview, checking networks in the intent without decryption).

ALTER TABLE site_ssid
  ADD COLUMN groups           jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(groups) = 'array'),
  ADD COLUMN ppsk_wrapped_key bytea,
  ADD COLUMN ppsk_ciphertext  bytea,
  ADD COLUMN ppsk_key_version integer,
  ADD COLUMN ppsk_meta        jsonb NOT NULL DEFAULT '[]'
    CHECK (jsonb_typeof(ppsk_meta) = 'array' AND jsonb_array_length(ppsk_meta) <= 10000),
  ADD CONSTRAINT site_ssid_ppsk_both CHECK ((ppsk_wrapped_key IS NULL) = (ppsk_ciphertext IS NULL)
                                            AND (ppsk_wrapped_key IS NULL) = (jsonb_array_length(ppsk_meta) = 0));

-- AP group of a managed device (id from the site intent; NULL = the default "all APs")
ALTER TABLE device_intent ADD COLUMN ap_group varchar(24) CHECK (ap_group ~ '^[a-z0-9-]{1,24}$');
