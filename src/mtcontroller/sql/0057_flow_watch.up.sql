-- Traffic watch per site: enabling individual detections and their thresholds (flowwatch.DEFAULTS, a missing key =
-- the default value). An empty {} = everything on with default thresholds.
ALTER TABLE site ADD COLUMN flow_watch jsonb NOT NULL DEFAULT '{}';
