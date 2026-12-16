-- Port profile "all site VLANs": tagged = '*' expands on use to the VLANs of the networks
-- of the device's site. The built-in profile (builtin) is created by the controller itself and cannot be deleted.
ALTER TABLE port_profile DROP CONSTRAINT port_profile_tagged_check;
ALTER TABLE port_profile ADD CONSTRAINT port_profile_tagged_check
    CHECK (tagged ~ '^(\*|([0-9]{1,4}(,[0-9]{1,4})*)?)$');
ALTER TABLE port_profile ADD COLUMN builtin boolean NOT NULL DEFAULT false;
