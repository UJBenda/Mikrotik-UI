-- Intervaly čtení po lokalitách: provoz portů (lehký dotaz jen na počítadla rozhraní) zvlášť od inventury.
-- Výchozí 5 minut pro obojí = chování jako dosud (provoz se čte s inventurou, žádný dotaz navíc).
ALTER TABLE site ADD COLUMN poll_traffic_s integer NOT NULL DEFAULT 300 CHECK (poll_traffic_s BETWEEN 30 AND 900);
ALTER TABLE site ADD COLUMN poll_inventory_min integer NOT NULL DEFAULT 5 CHECK (poll_inventory_min BETWEEN 2 AND 60);
-- Zátěž čtením: jak dlouho poslední čtení trvalo; traffic_slow_until = častější čtení provozu je u zařízení
-- dočasně vypnuté, protože je vytížené nebo odpovídá pomalu.
ALTER TABLE device ADD COLUMN traffic_at timestamptz;
ALTER TABLE device ADD COLUMN traffic_ms integer;
ALTER TABLE device ADD COLUMN inventory_ms integer;
ALTER TABLE device ADD COLUMN traffic_slow_until timestamptz;
ALTER TABLE device ADD COLUMN traffic_slow_why varchar(200);
