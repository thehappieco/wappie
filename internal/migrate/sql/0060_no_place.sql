-- A recovery is never refused for want of a place. The number comes back
-- paused, as every recovered number does, and this pause has a cause of its
-- own while the plan had no free place for it.
--
--   devices.pause_cause adds no_place: an owner recovered the number with the
--   workspace at its capacity or over it (store.Recover, the only writer). It
--   is Wappie's own pause, so paused_by_kind is app. A stop keeps it. A resume
--   or a relink ends it, and only while there is a place for the number
--   (store/places.go). Nothing here says whether there is one: that is asked
--   each time, the earliest placed_at first.
--
-- No table is added, no row-level security changes and no row changes. The
-- check reads every row of devices once.
--
-- Down-step (`migrate.Run` refuses a binary that does not know version 60, so
-- rolling back below it needs this first). Run only with `wappie-api` and
-- `wappie-billing` stopped, after checking this file against
-- `migration60_sha256` in the release's RELEASE.json, as the table owner. It
-- refuses while a version above 60 is applied; a refusal changes nothing. It
-- loses no number and no data: a number waiting for a place stays paused since
-- the same time, as a person's pause with no actor, and its people may then
-- resume it or link it again over the plan. A NOTICE says how many. A later
-- 0060 marks none of them again.
--
--      BEGIN;
--      SELECT pg_advisory_xact_lock(6289348710053007958);
--      DO $$
--      BEGIN
--        IF EXISTS (SELECT 1 FROM schema_migrations WHERE version > 60) THEN
--          RAISE EXCEPTION 'a migration after 0060 is applied; run its down-step first';
--        END IF;
--      END $$;
--      LOCK TABLE devices IN ACCESS EXCLUSIVE MODE;
--      ALTER TABLE devices DISABLE ROW LEVEL SECURITY;
--      DO $$
--      BEGIN
--        RAISE NOTICE '% numbers waiting for a place become a person''s pause',
--          (SELECT count(*) FROM devices WHERE pause_cause = 'no_place');
--      END $$;
--      -- devices_pause_times would take the new cause for a new pause.
--      ALTER TABLE devices DISABLE TRIGGER devices_touch, DISABLE TRIGGER devices_pause_times;
--      UPDATE devices SET pause_cause = 'person', paused_by_kind = NULL WHERE pause_cause = 'no_place';
--      ALTER TABLE devices ENABLE TRIGGER devices_touch, ENABLE TRIGGER devices_pause_times;
--      ALTER TABLE devices DROP CONSTRAINT devices_pause_cause_check,
--          ADD CONSTRAINT devices_pause_cause_check CHECK (pause_cause IN ('person', 'move', 'deletion', 'no_reader'));
--      CREATE OR REPLACE FUNCTION devices_pause_times() RETURNS trigger LANGUAGE plpgsql AS $$
--      BEGIN
--          IF NOT NEW.paused THEN
--              NEW.paused_at := NULL;
--              NEW.paused_by_kind := NULL;
--              NEW.paused_by_user := NULL;
--              IF TG_OP = 'UPDATE' THEN
--                  NEW.unpaused_at := CASE WHEN OLD.paused THEN clock_timestamp() ELSE OLD.unpaused_at END;
--              END IF;
--          ELSIF TG_OP = 'INSERT' OR NOT OLD.paused OR NEW.pause_cause IS DISTINCT FROM OLD.pause_cause THEN
--              -- A person's actor comes from its event (devices_paused_by_event)
--              -- or from the console's stop.
--              NEW.paused_at := clock_timestamp();
--              NEW.paused_by_kind := CASE WHEN NEW.pause_cause IN ('move', 'deletion', 'no_reader') THEN 'app' END;
--              NEW.paused_by_user := NULL;
--              IF TG_OP = 'UPDATE' THEN
--                  NEW.unpaused_at := OLD.unpaused_at;
--              END IF;
--          ELSE
--              -- Still paused, same cause: a second stop counts (pause_seq), but
--              -- the pause, its time and its actor stay the first one's.
--              NEW.paused_at := OLD.paused_at;
--              NEW.paused_by_kind := OLD.paused_by_kind;
--              NEW.paused_by_user := OLD.paused_by_user;
--              NEW.unpaused_at := OLD.unpaused_at;
--          END IF;
--          RETURN NEW;
--      END $$;
--      ALTER TABLE devices ENABLE ROW LEVEL SECURITY;
--      ALTER TABLE devices FORCE ROW LEVEL SECURITY;
--      DELETE FROM schema_migrations WHERE version = 60;
--      COMMIT;
--
-- It runs first: 0060 down, then 0059 down (whose guard refuses while 60 is
-- applied), and so on.
--
-- The `contract` commands refuse a schema at 59. So to go below 58 too, clear
-- before this one everything 0058's and 0057's down-steps refuse for.

ALTER TABLE devices DROP CONSTRAINT devices_pause_cause_check,
    ADD CONSTRAINT devices_pause_cause_check CHECK (pause_cause IN ('person', 'move', 'deletion', 'no_reader', 'no_place'));
-- 0057's body, with no_place an app's pause too.
CREATE OR REPLACE FUNCTION devices_pause_times() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT NEW.paused THEN
        NEW.paused_at := NULL;
        NEW.paused_by_kind := NULL;
        NEW.paused_by_user := NULL;
        IF TG_OP = 'UPDATE' THEN
            NEW.unpaused_at := CASE WHEN OLD.paused THEN clock_timestamp() ELSE OLD.unpaused_at END;
        END IF;
    ELSIF TG_OP = 'INSERT' OR NOT OLD.paused OR NEW.pause_cause IS DISTINCT FROM OLD.pause_cause THEN
        -- A person's actor comes from its event (devices_paused_by_event)
        -- or from the console's stop.
        NEW.paused_at := clock_timestamp();
        NEW.paused_by_kind := CASE WHEN NEW.pause_cause IN ('move', 'deletion', 'no_reader', 'no_place') THEN 'app' END;
        NEW.paused_by_user := NULL;
        IF TG_OP = 'UPDATE' THEN
            NEW.unpaused_at := OLD.unpaused_at;
        END IF;
    ELSE
        -- Still paused, same cause: a second stop counts (pause_seq), but
        -- the pause, its time and its actor stay the first one's.
        NEW.paused_at := OLD.paused_at;
        NEW.paused_by_kind := OLD.paused_by_kind;
        NEW.paused_by_user := OLD.paused_by_user;
        NEW.unpaused_at := OLD.unpaused_at;
    END IF;
    RETURN NEW;
END $$;
