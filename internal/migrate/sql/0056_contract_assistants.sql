-- The assistants' share of the settings part (R4/R5; the platform's spec,
-- section 14.2's integrations and mcp sections and 14.7's ai.* and mcp.*
-- kinds). The leader stays the only contract client: it measures and PUTs
-- both sections and runs their kinds. Nothing here calls the platform, and
-- no kind of either section is offered until an operator turns the
-- assistants switch on (whatserverd contract assistants on
-- --platform-told): while it is off both sections go with accepts [].
--
--   contract_settings_state.assistants  the switch, off until an operator
--                            turns it on. The leader's watcher reads it at
--                            each mode check and each 'assistants' notice on
--                            wappie_contract_mode. A binary before 0056 never
--                            reads it.
--   contract_sections_named  now gives a workspace recorded its integrations
--                            and mcp rows beside numbers; every recorded
--                            workspace gets both here.
--   notify-only triggers     on what the two sections show, each AFTER,
--                            RETURN NULL and only pg_notify on
--                            wappie_contract_settings: 'ai:' and the
--                            workspace for what integrations shows, 'mcp:'
--                            for what mcp shows (a switch change notifies
--                            both), and 'ai+:' and 'mcp+:' for their counters
--                            alone (notices, sends and drafts, charged
--                            tokens), which the leader debounces to 30 s.
--                            None takes a lock beyond its own row's, and a
--                            status check (last_seen_at, last_used_at,
--                            reader_notified_at, access_version) notifies
--                            nothing.
--
-- No table is added, no row-level security changes and no data is
-- rewritten.
--
-- Down-step (additive migration; `migrate.Run` refuses a binary that does not
-- know version 56, so rolling back below it needs this first). Run only with
-- `wappie-api` and `wappie-billing` stopped, after `whatserverd contract
-- assistants off --platform-told`, after checking this file against
-- `migration56_sha256` in the release's RELEASE.json, as the table owner.
-- It refuses while a version above 56 is applied, while the assistants
-- switch is not off, and while any ai.* or mcp.* row delivered again is
-- still open (an older leader runs neither section's kinds, so it would
-- answer it with a retry, and the tightening would be lost); a refusal
-- changes nothing. It deletes every integrations and mcp section (counted:
-- an older binary never renders one, DS25), drops the triggers and their
-- functions, gives contract_sections_named back its 0052 body and drops the
-- switch. After a later re-up the switch starts off.
--
--      BEGIN;
--      SELECT pg_advisory_xact_lock(6289348710053007958);
--      DO $$
--      BEGIN
--        IF EXISTS (SELECT 1 FROM schema_migrations WHERE version > 56) THEN
--          RAISE EXCEPTION 'a migration after 0056 is applied; run its down-step first';
--        END IF;
--        IF (SELECT assistants FROM contract_settings_state) <> 'off' THEN
--          RAISE EXCEPTION 'the assistants switch is on: run whatserverd contract assistants off first';
--        END IF;
--        IF EXISTS (SELECT 1 FROM contract_commands WHERE producer = 'wappie' AND again AND outcome IS NULL
--                     AND (kind LIKE 'ai.%' OR kind LIKE 'mcp.%') AND taken_at > clock_timestamp() - interval '720 hours') THEN
--          RAISE EXCEPTION 'an ai.* or mcp.* command delivered again is still open: let the leader answer it first';
--        END IF;
--        RAISE NOTICE 'dropping % integrations sections, % mcp sections',
--          (SELECT count(*) FROM contract_sections WHERE section = 'integrations'),
--          (SELECT count(*) FROM contract_sections WHERE section = 'mcp');
--      END $$;
--      DELETE FROM contract_sections WHERE section IN ('integrations', 'mcp');
--      DROP TRIGGER contract_assistants_tenant ON tenants;
--      DROP TRIGGER contract_assistants_connection ON mcp_connections;
--      DROP TRIGGER contract_assistants_connection_update ON mcp_connections;
--      DROP TRIGGER contract_assistants_key_device ON api_key_devices;
--      DROP TRIGGER contract_assistants_key ON api_keys;
--      DROP TRIGGER contract_assistants_key_update ON api_keys;
--      DROP TRIGGER contract_assistants_keychain ON ai_keychain;
--      DROP TRIGGER contract_assistants_keychain_update ON ai_keychain;
--      DROP TRIGGER contract_assistants_seen ON mcp_connection_seen;
--      DROP TRIGGER contract_assistants_notice ON mcp_connection_notices;
--      DROP TRIGGER contract_assistants_notice_update ON mcp_connection_notices;
--      DROP TRIGGER contract_assistants_outbound ON mcp_outbound;
--      DROP TRIGGER contract_assistants_outbound_update ON mcp_outbound;
--      DROP TRIGGER contract_assistants_usage ON ai_usage_daily;
--      DROP TRIGGER contract_assistants_usage_update ON ai_usage_daily;
--      DROP FUNCTION contract_assistants_mark();
--      DROP FUNCTION contract_assistants_tenant();
--      DROP FUNCTION contract_assistants_connection();
--      DROP FUNCTION contract_assistants_key_device();
--      CREATE OR REPLACE FUNCTION contract_sections_named() RETURNS trigger LANGUAGE plpgsql AS $f$
--      BEGIN
--          INSERT INTO contract_sections (workspace_id, section) VALUES (NEW.workspace_id, 'numbers') ON CONFLICT DO NOTHING;
--          RETURN NULL;
--      END $f$;
--      ALTER TABLE contract_settings_state DROP COLUMN assistants;
--      DELETE FROM schema_migrations WHERE version = 56;
--      COMMIT;
--
-- It runs first: 0056 down, then 0055 down (whose guard refuses while 56 is
-- applied), and so on. A down-step after a kit's step 12 is a class b window
-- of its own, never run on live data alone.

-- CREATE TRIGGER takes SHARE ROW EXCLUSIVE on tenants, mcp_connections,
-- api_keys and the other tables it names: deploy it with wappie-api and
-- wappie-billing stopped.

ALTER TABLE contract_settings_state
    -- off: integrations and mcp go with accepts [], and the leader answers
    -- their kinds kind_not_accepted (but one delivered again, which runs:
    -- the switch never holds a restore's tightening back). on: the kinds
    -- this binary runs, while settings are on.
    ADD COLUMN assistants text NOT NULL DEFAULT 'off' CHECK (assistants IN ('off', 'on'));

-- A workspace recorded after the leader started is due at once, its three
-- sections of Wappie's own producer. It only inserts, so it waits only on a
-- concurrent insert of the same key.
CREATE OR REPLACE FUNCTION contract_sections_named() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO contract_sections (workspace_id, section)
        SELECT NEW.workspace_id, s FROM unnest('{integrations,mcp,numbers}'::text[]) AS s ORDER BY s ON CONFLICT DO NOTHING;
    RETURN NULL;
END $$;
INSERT INTO contract_sections (workspace_id, section)
    SELECT w.workspace_id, s FROM contract_workspaces w, unnest('{integrations,mcp}'::text[]) AS s ORDER BY 1, 2
    ON CONFLICT DO NOTHING;

-- A row of a table one section shows: its tag (the trigger's argument, 'ai:',
-- 'mcp:', 'ai+:' or 'mcp+:') and the row's workspace, old and new.
CREATE FUNCTION contract_assistants_mark() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'INSERT' THEN
        PERFORM pg_notify('wappie_contract_settings', TG_ARGV[0] || OLD.tenant_id::text);
    END IF;
    IF TG_OP <> 'DELETE' THEN
        PERFORM pg_notify('wappie_contract_settings', TG_ARGV[0] || NEW.tenant_id::text);
    END IF;
    RETURN NULL;
END $$;

-- A workspace's own switches: both sections show them (mcp its switches,
-- integrations whether AI is on). A user's deletion sets mcp_switched_by
-- NULL through this event.
CREATE FUNCTION contract_assistants_tenant() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('wappie_contract_settings', 'mcp:' || NEW.id::text);
    PERFORM pg_notify('wappie_contract_settings', 'ai:' || NEW.id::text);
    RETURN NULL;
END $$;
CREATE TRIGGER contract_assistants_tenant
    AFTER UPDATE OF mcp_text, mcp_media, mcp_send, mcp_ai, mcp_switched_at, mcp_switched_by ON tenants FOR EACH ROW
    WHEN (OLD.mcp_text IS DISTINCT FROM NEW.mcp_text OR OLD.mcp_media IS DISTINCT FROM NEW.mcp_media
       OR OLD.mcp_send IS DISTINCT FROM NEW.mcp_send OR OLD.mcp_ai IS DISTINCT FROM NEW.mcp_ai
       OR OLD.mcp_switched_at IS DISTINCT FROM NEW.mcp_switched_at OR OLD.mcp_switched_by IS DISTINCT FROM NEW.mcp_switched_by)
    EXECUTE FUNCTION contract_assistants_tenant();

-- A connection: an AI authorization is integrations', any other mcp's. A
-- user's deletion cascades here.
CREATE FUNCTION contract_assistants_connection() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'INSERT' THEN
        PERFORM pg_notify('wappie_contract_settings', CASE WHEN OLD.kind = 'ai' THEN 'ai:' ELSE 'mcp:' END || OLD.tenant_id::text);
    END IF;
    IF TG_OP <> 'DELETE' THEN
        PERFORM pg_notify('wappie_contract_settings', CASE WHEN NEW.kind = 'ai' THEN 'ai:' ELSE 'mcp:' END || NEW.tenant_id::text);
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER contract_assistants_connection AFTER INSERT OR DELETE ON mcp_connections
    FOR EACH ROW EXECUTE FUNCTION contract_assistants_connection();
-- Only what a section shows: never last_seen_at (each status check),
-- reader_notified_at or reseal_mailed_at.
CREATE TRIGGER contract_assistants_connection_update AFTER UPDATE ON mcp_connections FOR EACH ROW
    WHEN ((OLD.kind, OLD.status, OLD.revoke_reason, OLD.revoked_at, OLD.activated_at, OLD.expires_at, OLD.resealed_at,
           OLD.renewed_at, OLD.first_used_at, OLD.media, OLD.send_mode, OLD.send_self, OLD.send_groups, OLD.send_paused_at,
           OLD.client_name, OLD.claimed_name, OLD.client_host, OLD.client_local, OLD.trust, OLD.redirect_host,
           OLD.history_days, OLD.api_key_id, OLD.created_by, OLD.ai_config, OLD.ai_paused_at, OLD.ai_off,
           OLD.ai_cap_tokens, OLD.ai_alerts)
       IS DISTINCT FROM
          (NEW.kind, NEW.status, NEW.revoke_reason, NEW.revoked_at, NEW.activated_at, NEW.expires_at, NEW.resealed_at,
           NEW.renewed_at, NEW.first_used_at, NEW.media, NEW.send_mode, NEW.send_self, NEW.send_groups, NEW.send_paused_at,
           NEW.client_name, NEW.claimed_name, NEW.client_host, NEW.client_local, NEW.trust, NEW.redirect_host,
           NEW.history_days, NEW.api_key_id, NEW.created_by, NEW.ai_config, NEW.ai_paused_at, NEW.ai_off,
           NEW.ai_cap_tokens, NEW.ai_alerts))
    EXECUTE FUNCTION contract_assistants_connection();

-- A key's numbers. The workspace is the key's, read with no lock; when the
-- key itself is deleted its row is gone here, and the api_keys DELETE
-- notifies instead.
CREATE FUNCTION contract_assistants_key_device() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    tenant uuid;
BEGIN
    IF TG_OP = 'DELETE' THEN
        SELECT k.tenant_id INTO tenant FROM api_keys k WHERE k.id = OLD.api_key_id;
    ELSE
        SELECT k.tenant_id INTO tenant FROM api_keys k WHERE k.id = NEW.api_key_id;
    END IF;
    IF tenant IS NOT NULL THEN
        PERFORM pg_notify('wappie_contract_settings', 'mcp:' || tenant::text);
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER contract_assistants_key_device AFTER INSERT OR DELETE ON api_key_devices
    FOR EACH ROW EXECUTE FUNCTION contract_assistants_key_device();

-- The keys (a connection's and the legacy tokens): never last_used_at or
-- access_version. created_by is set NULL by a user's deletion.
CREATE TRIGGER contract_assistants_key AFTER INSERT OR DELETE ON api_keys
    FOR EACH ROW EXECUTE FUNCTION contract_assistants_mark('mcp:');
CREATE TRIGGER contract_assistants_key_update
    AFTER UPDATE OF revoked_at, name, expires_at, scope, devices_restricted, acts_as, created_by ON api_keys FOR EACH ROW
    WHEN (OLD.revoked_at IS DISTINCT FROM NEW.revoked_at OR OLD.name IS DISTINCT FROM NEW.name
       OR OLD.expires_at IS DISTINCT FROM NEW.expires_at OR OLD.scope IS DISTINCT FROM NEW.scope
       OR OLD.devices_restricted IS DISTINCT FROM NEW.devices_restricted OR OLD.acts_as IS DISTINCT FROM NEW.acts_as
       OR OLD.created_by IS DISTINCT FROM NEW.created_by)
    EXECUTE FUNCTION contract_assistants_mark('mcp:');

-- The provider keys. A user's deletion cascades on their live keys; the
-- retention delete of long-deleted ones notifies too.
CREATE TRIGGER contract_assistants_keychain AFTER INSERT OR DELETE ON ai_keychain
    FOR EACH ROW EXECUTE FUNCTION contract_assistants_mark('ai:');
CREATE TRIGGER contract_assistants_keychain_update AFTER UPDATE OF deleted_at, label ON ai_keychain FOR EACH ROW
    WHEN (OLD.deleted_at IS DISTINCT FROM NEW.deleted_at OR OLD.label IS DISTINCT FROM NEW.label)
    EXECUTE FUNCTION contract_assistants_mark('ai:');

-- Who saw a connection.
CREATE TRIGGER contract_assistants_seen AFTER INSERT OR DELETE ON mcp_connection_seen
    FOR EACH ROW EXECUTE FUNCTION contract_assistants_mark('mcp:');

-- The counters: debounced to 30 s by the leader.
CREATE TRIGGER contract_assistants_notice AFTER INSERT ON mcp_connection_notices
    FOR EACH ROW EXECUTE FUNCTION contract_assistants_mark('mcp+:');
CREATE TRIGGER contract_assistants_notice_update AFTER UPDATE OF last_at, count ON mcp_connection_notices FOR EACH ROW
    WHEN (OLD.last_at IS DISTINCT FROM NEW.last_at OR OLD.count IS DISTINCT FROM NEW.count)
    EXECUTE FUNCTION contract_assistants_mark('mcp+:');
CREATE TRIGGER contract_assistants_outbound AFTER INSERT ON mcp_outbound
    FOR EACH ROW EXECUTE FUNCTION contract_assistants_mark('mcp+:');
CREATE TRIGGER contract_assistants_outbound_update AFTER UPDATE OF status ON mcp_outbound FOR EACH ROW
    WHEN (OLD.status IS DISTINCT FROM NEW.status)
    EXECUTE FUNCTION contract_assistants_mark('mcp+:');
CREATE TRIGGER contract_assistants_usage AFTER INSERT ON ai_usage_daily
    FOR EACH ROW EXECUTE FUNCTION contract_assistants_mark('ai+:');
CREATE TRIGGER contract_assistants_usage_update AFTER UPDATE OF charged_tokens ON ai_usage_daily FOR EACH ROW
    WHEN (OLD.charged_tokens IS DISTINCT FROM NEW.charged_tokens)
    EXECUTE FUNCTION contract_assistants_mark('ai+:');
