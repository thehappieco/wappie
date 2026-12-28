-- The end of the pins and of the security events (0048), which nothing could
-- delete before: each goes 13 months after its reason ended, by the hourly
-- pass (store.TrimIdentityRecords). Both tables stay insert only for
-- everything else, and the database decides, whatever the statement is.
--
--   platform_key_pins   a pin may go once it was recorded over 13 months ago,
--                       its sub has no account here (platform_identities),
--                       and no closing on record (contract_closings) says
--                       otherwise: one not carried out, a cancelled one
--                       included, keeps it, and one carried out keeps it for
--                       13 months from when it was seen. So the pin of a sub
--                       that never had an account goes 13 months after it was
--                       first recorded, one of an account goes 13 months
--                       after the account's closing, and an open hold, which
--                       keeps the account, keeps the pin. Who comes back is
--                       pinned again at the sign-in.
--   security_events     an event may go 13 months after it was recorded.
--
-- The 13 months are added to the row's time, never taken from the clock:
-- taken from it, the date goes backwards at the end of some months, and a row
-- just let go would be refused a second later.
--
-- platform_insert_only() stays for the wraps and for the four TRUNCATE
-- triggers. The two triggers keep their names, by which 0051's and 0052's
-- down-steps disable the events'. No table is added, no row-level security
-- changes and no row changes.
--
-- Down-step (additive migration; `migrate.Run` refuses a binary that does not
-- know version 59, so rolling back below it needs this first). Run only with
-- `wappie-api` and `wappie-billing` stopped, after checking this file against
-- `migration59_sha256` in the release's RELEASE.json, as the table owner. It
-- refuses while a version above 59 is applied; a refusal changes nothing. It
-- loses no row. What was deleted does not come back, and the older binary
-- keeps the rest for good, as it did.
--
--      BEGIN;
--      SELECT pg_advisory_xact_lock(6289348710053007958);
--      DO $$
--      BEGIN
--        IF EXISTS (SELECT 1 FROM schema_migrations WHERE version > 59) THEN
--          RAISE EXCEPTION 'a migration after 0059 is applied; run its down-step first';
--        END IF;
--      END $$;
--      CREATE OR REPLACE TRIGGER platform_key_pins_insert_only BEFORE UPDATE OR DELETE ON platform_key_pins
--          FOR EACH ROW EXECUTE FUNCTION platform_insert_only();
--      CREATE OR REPLACE TRIGGER security_events_insert_only BEFORE UPDATE OR DELETE ON security_events
--          FOR EACH ROW EXECUTE FUNCTION platform_insert_only();
--      DROP FUNCTION platform_key_pins_guard();
--      DROP FUNCTION security_events_guard();
--      DELETE FROM schema_migrations WHERE version = 59;
--      COMMIT;
--
-- It runs first: 0059 down, then 0058 down (whose guard refuses while 59 is
-- applied), and so on.
--
-- The `contract` commands refuse a schema at 58. So to go below 58 too, clear
-- before this one everything 0058's and 0057's down-steps refuse for.

CREATE FUNCTION platform_key_pins_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' AND OLD.pinned_at + interval '13 months' < clock_timestamp()
       AND NOT EXISTS (SELECT 1 FROM platform_identities i WHERE i.sub = OLD.sub)
       AND NOT EXISTS (SELECT 1 FROM contract_closings c WHERE c.sub = OLD.sub
           AND (c.forgotten_at IS NULL OR c.seen_at + interval '13 months' >= clock_timestamp())) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION '% is insert-only', TG_TABLE_NAME USING ERRCODE = 'P0001';
END $$ LANGUAGE plpgsql;

CREATE FUNCTION security_events_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' AND OLD.created_at + interval '13 months' < clock_timestamp() THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION '% is insert-only', TG_TABLE_NAME USING ERRCODE = 'P0001';
END $$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER platform_key_pins_insert_only BEFORE UPDATE OR DELETE ON platform_key_pins
    FOR EACH ROW EXECUTE FUNCTION platform_key_pins_guard();
CREATE OR REPLACE TRIGGER security_events_insert_only BEFORE UPDATE OR DELETE ON security_events
    FOR EACH ROW EXECUTE FUNCTION security_events_guard();
