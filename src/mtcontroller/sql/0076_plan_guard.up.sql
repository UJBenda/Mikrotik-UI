-- The safeguard of a change also watches the devices behind the changed one (guard.py): the result of its last look.
-- {"state": "ok"|"wait"|"hold", "watched": n, "missing": [{"id", "name"}], "at": iso}
ALTER TABLE config_plan ADD COLUMN guard jsonb;
