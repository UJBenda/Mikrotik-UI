-- Certainty of a client's location for estimating unmanaged switches (revision 12/2026): `loc` is the kind of place from the correlation
-- (edge = edge port, shared = between two managed devices, uncertain = uncertain, link = behind a link)
-- and `loc_runs` how many inventories in a row the same place came out. The map inserts "unmanaged switch (estimate)" only
-- from `shared` clients that stay there for several inventories – transient MAC table states are no proof.
ALTER TABLE client ADD COLUMN loc varchar(10) CHECK (loc IN ('edge', 'shared', 'uncertain', 'link'));
ALTER TABLE client ADD COLUMN loc_runs integer NOT NULL DEFAULT 0;
