-- Kdy proběhla poslední plná inventura (včetně pomalých sekcí – nastavení služeb, uživatelé, firewall…).
-- Mezi plnými se čtou jen rychle se měnící sekce, aby inventura nezatěžovala slabá zařízení.
ALTER TABLE device ADD COLUMN inventory_full_at timestamptz;
