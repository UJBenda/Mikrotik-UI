-- Automatická adopce jen v časovém okně a volitelně jen pro vyjmenovaná sériová čísla (revize 12/2026):
-- klíč lokality je ve výchozí konfiguraci každého připraveného zařízení, takže trvale zapnutá automatická
-- adopce by pustila do správy kohokoli, kdo ho získá. Lokality, které ji měly zapnutou, dostanou okno 24 h
-- od aktualizace – pak se samo zavře.
ALTER TABLE site ADD COLUMN auto_adopt_until timestamptz;
ALTER TABLE site ADD COLUMN auto_adopt_serials jsonb NOT NULL DEFAULT '[]'::jsonb;
UPDATE site SET auto_adopt_until = now() + make_interval(hours => 24) WHERE auto_adopt;
