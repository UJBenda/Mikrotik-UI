-- Jistota polohy klienta pro odhad nespravovaných switchů (revize 12/2026): `loc` je druh místa z korelace
-- (edge = koncový port, shared = mezi dvěma spravovanými zařízeními, uncertain = nejistá, link = za spojem)
-- a `loc_runs` kolik inventur po sobě vyšlo stejné místo. Mapa vkládá „nespravovaný switch (odhad)“ jen
-- z klientů `shared`, kteří tam vydrží několik inventur – přechodné stavy MAC tabulek nejsou důkaz.
ALTER TABLE client ADD COLUMN loc varchar(10) CHECK (loc IN ('edge', 'shared', 'uncertain', 'link'));
ALTER TABLE client ADD COLUMN loc_runs integer NOT NULL DEFAULT 0;
