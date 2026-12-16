-- Automatic adoption only within a time window and optionally only for listed serial numbers (revision 12/2026):
-- the site key is in the default configuration of every prepared device, so permanently enabled automatic
-- adoption would let anyone who obtains it into management. Sites that had it on get a 24 h window
-- from the update – then it closes by itself.
ALTER TABLE site ADD COLUMN auto_adopt_until timestamptz;
ALTER TABLE site ADD COLUMN auto_adopt_serials jsonb NOT NULL DEFAULT '[]'::jsonb;
UPDATE site SET auto_adopt_until = now() + make_interval(hours => 24) WHERE auto_adopt;
