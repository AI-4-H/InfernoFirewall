-- M9 threat-model review: partitions of `decisions` that existed when 0006 ran
-- (the default partition and the first daily ones, created by 0005) received the
-- blanket table grant. Row-level security is declared on the parent, so a query
-- that names a partition directly is not filtered by tenant, and 0006 only
-- revoked UPDATE and DELETE on the parent and the default partition. The
-- application role never queries a partition (inserts and reads go through the
-- parent), so nothing in the gateway depended on this; remove it anyway, so the
-- state matches what 0006 says it is.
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
        EXECUTE format('REVOKE ALL ON %I FROM fw_app', part.relname);
    END LOOP;
END $$;
