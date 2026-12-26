-- Restores the grant 0006 gave the partitions that existed then. Not a state
-- anyone should want to run in; it exists so the migration set stays reversible.
DO $$
DECLARE
    part record;
BEGIN
    FOR part IN
        SELECT c.relname
          FROM pg_inherits i
          JOIN pg_class c ON c.oid = i.inhrelid
          JOIN pg_class p ON p.oid = i.inhparent
          JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'public' AND p.relname = 'decisions'
    LOOP
        EXECUTE format('GRANT SELECT, INSERT ON %I TO fw_app', part.relname);
    END LOOP;
END $$;
