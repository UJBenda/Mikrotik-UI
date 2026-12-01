-- Sběr provozu po lokalitách: uchování (pětiminutové a hodinové součty), zápis nahlížení do auditu a sítě se
-- zvláštním režimem (neukládat cíle / nesledovat vůbec) – flow.CONF_DEFAULTS, chybějící klíč = výchozí.
ALTER TABLE site ADD COLUMN flow_conf jsonb NOT NULL DEFAULT '{}';
-- čištění dat z rozhraní (datacare): vyřešené alerty jdou smazat
GRANT DELETE ON alert TO {app_role};
