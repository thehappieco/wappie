-- Wappie Cloud's share of the settings part (R7; the platform's spec,
-- section 14.2's installations section and 14.7's installation.add,
-- installation.rename and licence.release). The leader stays the only
-- contract client: it takes every command, posts every result and PUTs
-- every section. Wappie Cloud (wappie-billing) runs its three kinds from the
-- shared ledger and measures the installations section into its own table.
-- Nothing here calls the platform, and nothing changes until an operator
-- turns Cloud on (whatserverd contract cloud on --platform-told): Wappie
-- Cloud measures and stores no document while the switch is off, so no
-- installations section goes before that.
--
--   contract_cloud_state     one row: the switch (off until an operator
--                            turns it on), Wappie Cloud's heartbeat
--                            (beat_at, on the database's clock, every 30 s)
--                            and the version it runs. Cloud is fresh while
--                            the switch is on and beat_at is within the last
--                            120 seconds, judged on the database's clock
--                            only.
--   contract_cloud_sections  per recorded workspace, the last installations
--                            document Wappie Cloud rendered: its seq on the
--                            workspace's one clock (doc_seq, DS3), when it
--                            was measured, truncated, its accepts and its
--                            data as sent (bytea). The leader sends it as it
--                            is while Cloud is fresh, and a stand-in of its
--                            data with accepts [] at a seq of its own while
--                            Cloud is stale or off.
--   contract_commands.claimed_by  which side answered a wappie-cloud row:
--                            set in the answer's own transaction, under the
--                            workspace's record, by compare-and-set, so
--                            exactly one side answers each row. Only a
--                            wappie-cloud row is ever claimed.
--   contract_commands_cloud_open  the open wappie-cloud rows, in take
--                            order: Wappie Cloud's runner reads only these.
--   contract_commands_cloud  AFTER INSERT OR UPDATE OF outcome, again of an
--                            open wappie-cloud row: 'cmd' on
--                            wappie_contract_cloud, so Wappie Cloud's runner
--                            looks at once (it also polls every 5 s).
--
-- None of the new tables carries row-level security: they are read and
-- written across workspaces, as contract_sections is, and hold no content
-- and no personal data (ids, counts, dates, states, and the installations
-- document the platform is sent anyway).
--
-- Down-step (additive migration; `migrate.Run` refuses a binary that does not
-- know version 55, so rolling back below it needs this first). Run only with
-- `wappie-api` and `wappie-billing` stopped, after `whatserverd contract
-- cloud off --platform-told`, after checking this file against
-- `migration55_sha256` in the release's RELEASE.json, as the table owner.
-- It refuses while a version above 55 is applied, while Cloud is not off,
-- while Cloud beat within the last 120 seconds, and while any wappie-cloud
-- row delivered again is still open (an older leader would answer it with a
-- retry, and the release it carries would be lost); a refusal changes
-- nothing. It deletes every installations section (counted: an older
-- binary never renders one, DS25), drops the trigger, the index, claimed_by
-- and both tables, and loses Cloud's documents and heartbeat. After a later
-- re-up Cloud starts off and measures every workspace again once on.
--
--      BEGIN;
--      SELECT pg_advisory_xact_lock(6289348710053007958);
--      DO $$
--      BEGIN
--        IF EXISTS (SELECT 1 FROM schema_migrations WHERE version > 55) THEN
--          RAISE EXCEPTION 'a migration after 0055 is applied; run its down-step first';
--        END IF;
--        IF (SELECT mode FROM contract_cloud_state) <> 'off' THEN
--          RAISE EXCEPTION 'Wappie Cloud is on: run whatserverd contract cloud off first';
--        END IF;
--        IF (SELECT beat_at > clock_timestamp() - interval '120 seconds' FROM contract_cloud_state) THEN
--          RAISE EXCEPTION 'Wappie Cloud beat within the last 120 seconds: stop wappie-billing first';
--        END IF;
--        IF EXISTS (SELECT 1 FROM contract_commands WHERE producer = 'wappie-cloud' AND again AND outcome IS NULL
--                     AND taken_at > clock_timestamp() - interval '720 hours') THEN
--          RAISE EXCEPTION 'a wappie-cloud command delivered again is still open: let Wappie Cloud answer it first';
--        END IF;
--        RAISE NOTICE 'dropping % installations sections, % Wappie Cloud documents, % claims',
--          (SELECT count(*) FROM contract_sections WHERE section = 'installations'),
--          (SELECT count(*) FROM contract_cloud_sections),
--          (SELECT count(*) FROM contract_commands WHERE claimed_by IS NOT NULL);
--      END $$;
--      DELETE FROM contract_sections WHERE section = 'installations';
--      DROP TRIGGER contract_commands_cloud ON contract_commands;
--      DROP FUNCTION contract_commands_cloud();
--      DROP INDEX contract_commands_cloud_open;
--      ALTER TABLE contract_commands DROP CONSTRAINT contract_commands_claimed_by_cloud,
--        DROP COLUMN claimed_by;
--      DROP TABLE contract_cloud_sections;
--      DROP TABLE contract_cloud_state;
--      DELETE FROM schema_migrations WHERE version = 55;
--      COMMIT;
--
-- It runs first: 0055 down, then 0054 down (whose guard refuses while 55 is
-- applied), and so on. A down-step after a kit's step 12 is a class b window
-- of its own, never run on live data alone.

-- It locks only contract_* tables (contract_commands, and contract_workspaces
-- for the new foreign key), never tenants, users or workspace_memberships:
-- wappie-billing's transactions never wait for it.

CREATE TABLE contract_cloud_state (
    id         boolean     PRIMARY KEY DEFAULT true CHECK (id),
    -- off: the leader answers every wappie-cloud row kind_not_accepted (but
    -- one delivered again, which waits) and sends a stand-in of Cloud's last
    -- document, if any, with accepts []. on: Wappie Cloud runs its kinds and
    -- measures (only while on), its documents going while its heartbeat is
    -- fresh.
    mode       text        NOT NULL DEFAULT 'off' CHECK (mode IN ('off', 'on')),
    -- Wappie Cloud's heartbeat, on the database's clock, and its version.
    beat_at    timestamptz,
    version    text        CHECK (length(version) <= 64),
    -- When the switch last changed.
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
INSERT INTO contract_cloud_state DEFAULT VALUES;

CREATE TABLE contract_cloud_sections (
    workspace_id uuid        NOT NULL REFERENCES contract_workspaces(workspace_id) ON DELETE CASCADE,
    section      text        NOT NULL CHECK (section = 'installations'),
    -- The document's seq on the workspace's one clock (sections_seq).
    doc_seq      bigint      NOT NULL CHECK (doc_seq >= 1),
    measured_at  timestamptz NOT NULL,
    truncated    boolean     NOT NULL,
    accepts      text[]      NOT NULL,
    -- The section's data as rendered: JSON, kept as bytes.
    data         bytea       NOT NULL CHECK (length(data) <= 1048576),
    PRIMARY KEY (workspace_id, section)
);

ALTER TABLE contract_commands ADD COLUMN claimed_by text CHECK (claimed_by IN ('wappie', 'wappie-cloud')),
    ADD CONSTRAINT contract_commands_claimed_by_cloud CHECK (claimed_by IS NULL OR producer = 'wappie-cloud');
CREATE INDEX contract_commands_cloud_open ON contract_commands (take_seq) WHERE producer = 'wappie-cloud' AND outcome IS NULL;

CREATE FUNCTION contract_commands_cloud() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('wappie_contract_cloud', 'cmd');
    RETURN NULL;
END $$;
CREATE TRIGGER contract_commands_cloud AFTER INSERT OR UPDATE OF outcome, again ON contract_commands FOR EACH ROW
    WHEN (NEW.producer = 'wappie-cloud' AND NEW.outcome IS NULL) EXECUTE FUNCTION contract_commands_cloud();
