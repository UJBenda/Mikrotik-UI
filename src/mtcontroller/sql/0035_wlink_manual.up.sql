-- Segments over an unmanaged device are no longer searched for automatically (it produced dozens of false pairs and false outages).
-- A watched segment is created by the admin manually; automatically found ones are deleted including their measurements.
DELETE FROM wlink WHERE kind = 'foreign';
ALTER TABLE wlink ADD COLUMN manual boolean NOT NULL DEFAULT false;
