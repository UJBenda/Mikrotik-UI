-- Hlídání provozu po lokalitách: zapnutí jednotlivých zjištění a jejich prahy (flowwatch.DEFAULTS, chybějící klíč =
-- výchozí hodnota). Prázdné {} = vše zapnuto s výchozími prahy.
ALTER TABLE site ADD COLUMN flow_watch jsonb NOT NULL DEFAULT '{}';
