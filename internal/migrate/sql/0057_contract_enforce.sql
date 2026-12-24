-- The platform contract at enforce for memberships (release 1 of the
-- enforce plan of 2026-12-24). Installed at observe, it changes nothing by
-- itself: contract_state.mode may now be 'enforce', which only an operator
-- sets, and only once a dry run was read (contract_state_enforce_read).
--
--   contract_state.apply_read_*
--                       the dry run an operator read: of which generation,
--                       when, by whom and its digest. While it is not the
--                       stored generation's, every removal a document makes
--                       is held.
--   contract_accounts.applied_*, apply_*
--                       how far each sub's document was applied, and the
--                       part left for a later pass (apply_held):
--                       workspace_moving, workspace_busy,
--                       return_unsettled, no_tenant, enable_unproven,
--                       personal_mismatch, closing_unconfirmed.
--   contract_accounts.answer_*
--                       the last signed answer for the sub, whatever its
--                       version: when, which version, and whether it agrees
--                       with the stored document. A release needs one that
--                       does; fresh_at alone moves for a lower version too.
--   contract_workspaces.applied_wversion, applied_status
--                       the workspace part applied; closed only where the
--                       apply suspended it.
--   users.disabled_by   operator or contract, set by the trigger
--                       users_disabled_by exactly on a disabled account.
--   contract_holds      one row per held removal: a person's removal whose
--                       keys are kept, sealed, until an operator releases
--                       it or the person is back. At most one open per person
--                       and workspace. No foreign key deletes an open one
--                       but the workspace's.
--   contract_held_grants, contract_held_permissions
--                       what an open hold keeps. Nothing but the hold's own
--                       functions (store/contract_holds.go) reads or writes
--                       them. Forced row-level security: the envelopes are
--                       key material.
--   contract_hold_guard refuses a membership while its hold is open (WS003).
--   contract_kept_services
--                       a service account left as a number's only key holder
--                       after a recovery: no working key may act as it
--                       (api_keys_kept_service, WS004).
--   contract_service_inviters
--                       who invited each standing service account. invites
--                       says so for 30 days only (Housekeeping).
--   contract_operator_acts
--                       one row per operator command that changed something.
--   contract_closings   one row per closed account seen. Release 1 only
--                       writes seen_at; the rest is release 2's.
--   contract_person_notices
--                       a notice of the account, not of a number: what a
--                       recovery ended. Its ids share device_notices'
--                       sequence, since both go in the person document.
--   api_keys.revoke_reason, mcp_connections.revoke_reason
--                       contract, orphan_service; credentials_revoked.
--   device_notices.raised_by_kind
--                       adds app.
--   devices.pause_cause adds no_reader: capture stopped at a release that
--                       left nobody able to read the number.
--   device_transfers.actor_id, mcp_outbound.decided_by
--                       ON DELETE SET NULL, so release 2 can forget a
--                       closed account.
--   device_transfers.command_id, contract_commands.act, act_at
--                       for item.move_out (R6). Nothing writes them yet.
--
-- Down-step (`migrate.Run` refuses a binary that does not know version 57,
-- so rolling back below it needs this first). Run only with `wappie-api` and
-- `wappie-billing` stopped, after checking this file against
-- `migration57_sha256` in the release's RELEASE.json, as the table owner.
-- It refuses while a version above 57 is applied, the mode is enforce, a
-- hold is open (its envelopes may be a number's only key), an account or a
-- team is suspended by a document (an older binary cannot lift it), a
-- closing is confirmed and neither finished nor cancelled, or an open
-- command carries its act; a refusal changes nothing. It loses, each
-- counted, the closed holds, the closings, which services are kept (their
-- keys stay revoked), who invited each service, the operators' acts, the
-- persons' notices, the notices an app raised and the transfer records with
-- no actor. It loses, uncounted, how far each document was applied, each
-- sub's last answer, the dry run read, why each API key was revoked
-- (api_keys.revoke_reason) and the reason of an assistant a recovery ended
-- (credentials_revoked, NULL after); both stay revoked. A number paused for
-- no reader stays paused since the same time, as a person's pause with no
-- actor. A later 0057 fills the inviters only from the invitations that are
-- left (30 days).
--
--      BEGIN;
--      SELECT pg_advisory_xact_lock(6289348710053007958);
--      DO $$
--      BEGIN
--        IF EXISTS (SELECT 1 FROM schema_migrations WHERE version > 57) THEN
--          RAISE EXCEPTION 'a migration after 0057 is applied; run its down-step first';
--        END IF;
--        IF (SELECT mode FROM contract_state) = 'enforce' THEN
--          RAISE EXCEPTION 'the contract is at enforce: run whatserverd contract mode observe first';
--        END IF;
--      END $$;
--      LOCK TABLE tenants, users, workspace_memberships, devices, api_keys, mcp_connections, device_transfers, mcp_outbound,
--        device_notices, contract_state, contract_accounts, contract_workspaces, contract_commands, contract_holds IN ACCESS EXCLUSIVE MODE;
--      -- Off before the guards below read them: with it on they read nothing.
--      ALTER TABLE users DISABLE ROW LEVEL SECURITY;
--      ALTER TABLE devices DISABLE ROW LEVEL SECURITY;
--      ALTER TABLE device_transfers DISABLE ROW LEVEL SECURITY;
--      ALTER TABLE device_notices DISABLE ROW LEVEL SECURITY;
--      DO $$
--      BEGIN
--        IF EXISTS (SELECT 1 FROM contract_holds WHERE closed_at IS NULL) THEN
--          RAISE EXCEPTION 'a removal is held: release or lift every hold first (whatserverd contract holds)';
--        END IF;
--        IF EXISTS (SELECT 1 FROM users WHERE disabled_by = 'contract') THEN
--          RAISE EXCEPTION 'an account is suspended by a document: lift it or mark it as the operator''s first';
--        END IF;
--        IF EXISTS (SELECT 1 FROM contract_workspaces WHERE applied_status = 'closed') THEN
--          RAISE EXCEPTION 'a team is suspended by a document: lift it or mark it as the operator''s first';
--        END IF;
--        IF EXISTS (SELECT 1 FROM contract_closings WHERE confirmed_at IS NOT NULL AND forgotten_at IS NULL AND canceled_at IS NULL) THEN
--          RAISE EXCEPTION 'a confirmed closing is under way: finish or cancel it first';
--        END IF;
--        IF EXISTS (SELECT 1 FROM contract_commands WHERE act IS NOT NULL AND (outcome IS NULL OR outcome = 'in_progress')) THEN
--          RAISE EXCEPTION 'a command is between its judgement and its finish: let the leader answer it first';
--        END IF;
--        RAISE NOTICE 'dropping % closed holds, % closing records, % kept services, % service inviters, % operator acts, % person notices, % app notices, % transfer records with no actor; % numbers paused for no reader become a person''s pause',
--          (SELECT count(*) FROM contract_holds), (SELECT count(*) FROM contract_closings),
--          (SELECT count(*) FROM contract_kept_services), (SELECT count(*) FROM contract_service_inviters),
--          (SELECT count(*) FROM contract_operator_acts), (SELECT count(*) FROM contract_person_notices),
--          (SELECT count(*) FROM device_notices WHERE raised_by_kind = 'app'),
--          (SELECT count(*) FROM device_transfers WHERE actor_id IS NULL),
--          (SELECT count(*) FROM devices WHERE pause_cause = 'no_reader');
--      END $$;
--      ALTER TABLE contract_commands DROP CONSTRAINT contract_commands_act_shape, DROP COLUMN act_at, DROP COLUMN act;
--      DELETE FROM device_transfers WHERE actor_id IS NULL;
--      ALTER TABLE device_transfers DROP COLUMN command_id,
--          DROP CONSTRAINT device_transfers_actor_id_fkey,
--          ADD CONSTRAINT device_transfers_actor_id_fkey FOREIGN KEY (actor_id) REFERENCES users(id),
--          ALTER COLUMN actor_id SET NOT NULL;
--      ALTER TABLE mcp_outbound DROP CONSTRAINT mcp_outbound_decided_by_fkey,
--          ADD CONSTRAINT mcp_outbound_decided_by_fkey FOREIGN KEY (decided_by) REFERENCES users(id);
--      -- devices_pause_times would take the new cause for a new pause.
--      ALTER TABLE devices DISABLE TRIGGER devices_touch, DISABLE TRIGGER devices_pause_times;
--      UPDATE devices SET pause_cause = 'person', paused_by_kind = NULL WHERE pause_cause = 'no_reader';
--      ALTER TABLE devices ENABLE TRIGGER devices_touch, ENABLE TRIGGER devices_pause_times;
--      ALTER TABLE devices DROP CONSTRAINT devices_pause_cause_check,
--          ADD CONSTRAINT devices_pause_cause_check CHECK (pause_cause IN ('person', 'move', 'deletion'));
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
--              NEW.paused_by_kind := CASE WHEN NEW.pause_cause IN ('move', 'deletion') THEN 'app' END;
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
--      DELETE FROM device_notices WHERE raised_by_kind = 'app';
--      ALTER TABLE device_notices DROP CONSTRAINT device_notices_raised_by_kind_check,
--          ADD CONSTRAINT device_notices_raised_by_kind_check CHECK (raised_by_kind IN ('person', 'key'));
--      DROP TABLE contract_person_notices;
--      DROP TABLE contract_closings;
--      UPDATE mcp_connections SET revoke_reason = NULL WHERE revoke_reason = 'credentials_revoked';
--      ALTER TABLE mcp_connections DROP CONSTRAINT mcp_connections_revoke_reason_check,
--          ADD CONSTRAINT mcp_connections_revoke_reason_check CHECK (revoke_reason IN (
--          'console', 'reader', 'reuse_detected', 'relay_failed', 'pending_expired', 'expired', 'service_removed',
--          'service_disabled', 'member_removed', 'member_disabled', 'access_lost', 'ai_key_deleted', 'replaced', 'idle'));
--      DROP TRIGGER api_keys_kept_service ON api_keys;
--      DROP FUNCTION api_keys_kept_service();
--      ALTER TABLE api_keys DROP CONSTRAINT api_keys_revoke_reason_shape, DROP COLUMN revoke_reason;
--      DROP TABLE contract_kept_services;
--      DROP TABLE contract_service_inviters;
--      DROP TABLE contract_operator_acts;
--      DROP TRIGGER contract_hold_guard ON workspace_memberships;
--      DROP FUNCTION contract_hold_guard();
--      DROP TABLE contract_held_permissions;
--      DROP TABLE contract_held_grants;
--      DROP TABLE contract_holds;
--      DROP TRIGGER users_disabled_by ON users;
--      DROP FUNCTION users_disabled_by();
--      ALTER TABLE users DROP CONSTRAINT users_disabled_by_shape, DROP COLUMN disabled_by;
--      ALTER TABLE users ENABLE ROW LEVEL SECURITY;
--      ALTER TABLE users FORCE ROW LEVEL SECURITY;
--      ALTER TABLE devices ENABLE ROW LEVEL SECURITY;
--      ALTER TABLE devices FORCE ROW LEVEL SECURITY;
--      ALTER TABLE device_transfers ENABLE ROW LEVEL SECURITY;
--      ALTER TABLE device_transfers FORCE ROW LEVEL SECURITY;
--      ALTER TABLE device_notices ENABLE ROW LEVEL SECURITY;
--      ALTER TABLE device_notices FORCE ROW LEVEL SECURITY;
--      ALTER TABLE contract_workspaces DROP COLUMN applied_status, DROP COLUMN applied_wversion;
--      ALTER TABLE contract_accounts DROP CONSTRAINT contract_accounts_apply_held_shape, DROP CONSTRAINT contract_accounts_answer_shape,
--          DROP COLUMN answer_agrees, DROP COLUMN answer_version, DROP COLUMN answer_at,
--          DROP COLUMN apply_last_at, DROP COLUMN apply_held_since, DROP COLUMN apply_held,
--          DROP COLUMN applied_credentials_revoked_at, DROP COLUMN applied_sessions_revoked_at,
--          DROP COLUMN applied_disabled_at, DROP COLUMN applied_version, DROP COLUMN applied_generation;
--      ALTER TABLE contract_state DROP CONSTRAINT contract_state_enforce_read, DROP CONSTRAINT contract_state_apply_read_shape,
--          DROP COLUMN apply_read_digest, DROP COLUMN apply_read_by, DROP COLUMN apply_read_at, DROP COLUMN apply_read_generation,
--          DROP CONSTRAINT contract_state_mode_check,
--          ADD CONSTRAINT contract_state_mode_check CHECK (mode IN ('off', 'observe'));
--      DO $$
--      DECLARE c text;
--      BEGIN
--          SELECT conname INTO STRICT c FROM pg_constraint
--           WHERE conrelid = 'contract_state'::regclass AND contype = 'c'
--             AND pg_get_constraintdef(oid) LIKE '%events_paused_at%';
--          EXECUTE format('ALTER TABLE contract_state DROP CONSTRAINT %I', c);
--          EXECUTE format('ALTER TABLE contract_state ADD CONSTRAINT %I CHECK '
--              '((events_paused_at IS NULL) = (mode = ''observe'') OR events_from IS NULL)', c);
--      END $$;
--      DELETE FROM schema_migrations WHERE version = 57;
--      COMMIT;
--
-- It runs first: 0057 down, then 0056 down (whose guard refuses while 57 is
-- applied), and so on.

-- ALTER TABLE users takes ACCESS EXCLUSIVE, so the three tables billing
-- locks are taken so from the start: deploy it with wappie-api and
-- wappie-billing stopped.
LOCK TABLE tenants, users, workspace_memberships IN ACCESS EXCLUSIVE MODE;

-- The mode. The second CHECK has no name of its own in 0051, so it is found
-- by its text and put back under the same name.
ALTER TABLE contract_state DROP CONSTRAINT contract_state_mode_check,
    ADD CONSTRAINT contract_state_mode_check CHECK (mode IN ('off', 'observe', 'enforce'));
DO $$
DECLARE c text;
BEGIN
    SELECT conname INTO STRICT c FROM pg_constraint
     WHERE conrelid = 'contract_state'::regclass AND contype = 'c'
       AND pg_get_constraintdef(oid) LIKE '%events_paused_at%';
    EXECUTE format('ALTER TABLE contract_state DROP CONSTRAINT %I', c);
    EXECUTE format('ALTER TABLE contract_state ADD CONSTRAINT %I CHECK '
        '((events_paused_at IS NULL) = (mode IN (''observe'', ''enforce'')) OR events_from IS NULL)', c);
END $$;
ALTER TABLE contract_state
    ADD COLUMN apply_read_generation uuid,
    ADD COLUMN apply_read_at         timestamptz,
    ADD COLUMN apply_read_by         text  CHECK (char_length(apply_read_by) BETWEEN 1 AND 80),
    ADD COLUMN apply_read_digest     bytea CHECK (octet_length(apply_read_digest) = 32),
    ADD CONSTRAINT contract_state_apply_read_shape CHECK (
            (apply_read_generation IS NULL) = (apply_read_at IS NULL)
        AND (apply_read_at IS NULL) = (apply_read_by IS NULL)
        AND (apply_read_at IS NULL) = (apply_read_digest IS NULL)),
    ADD CONSTRAINT contract_state_enforce_read CHECK (mode <> 'enforce' OR apply_read_at IS NOT NULL);

ALTER TABLE contract_accounts
    ADD COLUMN applied_generation             uuid,
    ADD COLUMN applied_version                bigint,
    ADD COLUMN applied_disabled_at            timestamptz,
    ADD COLUMN applied_sessions_revoked_at    timestamptz,
    ADD COLUMN applied_credentials_revoked_at timestamptz,
    ADD COLUMN apply_held                     text CHECK (apply_held IN
        ('workspace_moving', 'workspace_busy', 'return_unsettled', 'no_tenant', 'enable_unproven',
         'personal_mismatch', 'closing_unconfirmed')),
    ADD COLUMN apply_held_since               timestamptz,
    ADD COLUMN apply_last_at                  timestamptz,
    ADD COLUMN answer_at                      timestamptz,
    ADD COLUMN answer_version                 bigint,
    ADD COLUMN answer_agrees                  boolean,
    ADD CONSTRAINT contract_accounts_answer_shape CHECK (
            (answer_at IS NULL) = (answer_version IS NULL) AND (answer_at IS NULL) = (answer_agrees IS NULL)),
    ADD CONSTRAINT contract_accounts_apply_held_shape CHECK ((apply_held IS NULL) = (apply_held_since IS NULL));

ALTER TABLE contract_workspaces
    ADD COLUMN applied_wversion bigint,
    ADD COLUMN applied_status   text CHECK (applied_status IN ('open', 'closed'));

-- Who disabled an account. Every one disabled before this is the
-- operator's: no document was applied before.
ALTER TABLE users ADD COLUMN disabled_by text CHECK (disabled_by IN ('operator', 'contract'));
ALTER TABLE users DISABLE ROW LEVEL SECURITY;
ALTER TABLE users DISABLE TRIGGER users_touch;
UPDATE users SET disabled_by = 'operator' WHERE status = 'disabled';
ALTER TABLE users ENABLE TRIGGER users_touch;
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
ALTER TABLE users ADD CONSTRAINT users_disabled_by_shape CHECK ((status = 'disabled') = (disabled_by IS NOT NULL));
-- The contract's only inside the apply (app.contract_apply), and never over
-- an operator's. Any other write of status 'disabled' makes it the
-- operator's, which is how an operator adopts a contract disable.
CREATE FUNCTION users_disabled_by() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status <> 'disabled' THEN
        NEW.disabled_by := NULL;
    ELSIF coalesce(current_setting('app.contract_apply', true), '') = 'on' THEN
        NEW.disabled_by := CASE WHEN TG_OP = 'UPDATE' AND OLD.status = 'disabled' THEN OLD.disabled_by ELSE 'contract' END;
    ELSE
        NEW.disabled_by := 'operator';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER users_disabled_by BEFORE INSERT OR UPDATE OF status ON users
    FOR EACH ROW EXECUTE FUNCTION users_disabled_by();

CREATE TABLE contract_holds (
    id                uuid        PRIMARY KEY,
    workspace_id      uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    -- NULL only on a closed hold: an account with an open one cannot be
    -- deleted (contract_holds_open_person refuses the SET NULL).
    user_id           uuid        REFERENCES users(id) ON DELETE SET NULL,
    sub               uuid        NOT NULL,
    -- The membership's role when it went: what a lift gives back.
    role              text        NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    opened_at         timestamptz NOT NULL DEFAULT clock_timestamp(),
    opened_by         text        NOT NULL CHECK (opened_by IN ('document', 'operator')),
    operator          text        CHECK (char_length(operator) BETWEEN 1 AND 80),
    -- The document that removed the person (a document's).
    opened_generation uuid,
    opened_version    bigint,
    -- Why it is held.
    strands           int         NOT NULL DEFAULT 0 CHECK (strands >= 0),
    last_owner        boolean     NOT NULL DEFAULT false,
    unsettled         boolean     NOT NULL DEFAULT false,
    -- What was sealed, counted at the opening.
    numbers           int         NOT NULL DEFAULT 0 CHECK (numbers >= 0),
    grants            int         NOT NULL DEFAULT 0 CHECK (grants >= 0),
    -- The operator told the platform of it.
    told_at           timestamptz,
    told_by           text        CHECK (char_length(told_by) BETWEEN 1 AND 80),
    closed_at         timestamptz,
    closed_as         text        CHECK (closed_as IN ('released', 'returned', 'gone')),
    -- The operator who released or lifted it; NULL when the apply ended it
    -- (returned, or gone with nothing left to keep).
    closed_by         text        CHECK (char_length(closed_by) BETWEEN 1 AND 80),
    -- The answer that repeated the removal, on a release.
    repeat_generation uuid,
    repeat_version    bigint,
    repeat_at         timestamptz,
    UNIQUE (id, workspace_id),
    CONSTRAINT contract_holds_reason      CHECK (strands > 0 OR last_owner OR unsettled),
    CONSTRAINT contract_holds_opened      CHECK ((opened_by = 'operator') = (operator IS NOT NULL)
        AND (opened_by = 'document') = (opened_generation IS NOT NULL)
        AND (opened_generation IS NULL) = (opened_version IS NULL)),
    CONSTRAINT contract_holds_told        CHECK ((told_at IS NULL) = (told_by IS NULL)),
    CONSTRAINT contract_holds_closed      CHECK ((closed_at IS NULL) = (closed_as IS NULL)
        AND (closed_by IS NULL OR closed_at IS NOT NULL)),
    CONSTRAINT contract_holds_released    CHECK ((closed_as IS NOT DISTINCT FROM 'released') = (repeat_at IS NOT NULL)
        AND (repeat_at IS NULL) = (repeat_generation IS NULL) AND (repeat_at IS NULL) = (repeat_version IS NULL)
        AND (repeat_at IS NULL OR closed_by IS NOT NULL)),
    CONSTRAINT contract_holds_open_person CHECK (closed_at IS NOT NULL OR user_id IS NOT NULL)
);
CREATE UNIQUE INDEX contract_holds_one_open ON contract_holds (workspace_id, user_id) WHERE closed_at IS NULL;
CREATE INDEX contract_holds_user      ON contract_holds (user_id) WHERE user_id IS NOT NULL;
CREATE INDEX contract_holds_closed_at ON contract_holds (closed_at) WHERE closed_at IS NOT NULL;

-- The envelopes. They go with the number's archive key (a purge, a reset)
-- and with their hold's row, and are deleted at its end.
CREATE TABLE contract_held_grants (
    hold_id    uuid        NOT NULL,
    tenant_id  uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    device_id  uuid        NOT NULL,
    epoch      integer     NOT NULL,
    sealed_dsk bytea       NOT NULL,
    granted_by uuid        REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (hold_id, device_id, epoch),
    FOREIGN KEY (hold_id, tenant_id) REFERENCES contract_holds(id, workspace_id) ON DELETE CASCADE,
    FOREIGN KEY (device_id, epoch) REFERENCES device_archive_keys(device_id, epoch) ON DELETE CASCADE
);
CREATE INDEX contract_held_grants_by_device ON contract_held_grants (device_id, epoch);

CREATE TABLE contract_held_permissions (
    hold_id    uuid    NOT NULL,
    tenant_id  uuid    NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    device_id  uuid    NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    can_read   boolean NOT NULL,
    can_send   boolean NOT NULL,
    can_manage boolean NOT NULL,
    PRIMARY KEY (hold_id, device_id),
    FOREIGN KEY (hold_id, tenant_id) REFERENCES contract_holds(id, workspace_id) ON DELETE CASCADE
);
CREATE INDEX contract_held_permissions_by_device ON contract_held_permissions (device_id);

ALTER TABLE contract_held_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE contract_held_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON contract_held_grants
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
ALTER TABLE contract_held_permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE contract_held_permissions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON contract_held_permissions
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- No membership while its hold is open: an invitation accepted, a signup or
-- any later writer would otherwise bring the person in beside sealed keys.
-- The hold's own return closes the hold first. The workspace's row is taken
-- first, as the foreign key would take it after: a removal in flight holds
-- it FOR UPDATE, so its hold is seen.
CREATE FUNCTION contract_hold_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM 1 FROM tenants WHERE id = NEW.tenant_id FOR KEY SHARE;
    IF EXISTS (SELECT 1 FROM contract_holds WHERE workspace_id = NEW.tenant_id AND user_id = NEW.user_id AND closed_at IS NULL) THEN
        RAISE EXCEPTION 'this person''s removal from the workspace is held' USING ERRCODE = 'WS003';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER contract_hold_guard BEFORE INSERT ON workspace_memberships
    FOR EACH ROW EXECUTE FUNCTION contract_hold_guard();

-- A service account kept as a number's only key holder. The row lives
-- exactly as long as it is kept; it goes with the membership.
CREATE TABLE contract_kept_services (
    tenant_id uuid        NOT NULL,
    user_id   uuid        NOT NULL,
    -- The person whose recovery stopped it.
    sub       uuid        NOT NULL,
    kept_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, user_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES workspace_memberships(tenant_id, user_id) ON DELETE CASCADE
);

-- Who invited a standing service account (role service, no deadline). A
-- recovery of that person stops it. NULL invited_by: the operator's own
-- invitation (whatserverd invite), or its inviter's account is gone.
-- No row: unknown, which the dry run names until an operator says.
CREATE TABLE contract_service_inviters (
    tenant_id  uuid        NOT NULL,
    user_id    uuid        NOT NULL,
    invited_by uuid        REFERENCES users(id) ON DELETE SET NULL,
    -- When the invitation was made, not when it was redeemed: an
    -- invitation from before a recovery stops its service all the same.
    invited_at timestamptz NOT NULL,
    known_by   text        NOT NULL CHECK (known_by IN ('signup', 'backfill', 'operator')),
    PRIMARY KEY (tenant_id, user_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES workspace_memberships(tenant_id, user_id) ON DELETE CASCADE
);
CREATE INDEX contract_service_inviters_by ON contract_service_inviters (invited_by) WHERE invited_by IS NOT NULL;
-- Every workspace's: with the policy on, the join would match nothing.
ALTER TABLE workspace_memberships DISABLE ROW LEVEL SECURITY;
INSERT INTO contract_service_inviters (tenant_id, user_id, invited_by, invited_at, known_by)
SELECT DISTINCT ON (i.tenant_id, i.claimed_by) i.tenant_id, i.claimed_by, i.created_by, i.created_at, 'backfill'
  FROM invites i JOIN workspace_memberships m ON m.tenant_id = i.tenant_id AND m.user_id = i.claimed_by
 WHERE i.role = 'service' AND NOT i.provisional AND i.completed_at IS NOT NULL AND m.role = 'service'
 ORDER BY i.tenant_id, i.claimed_by, i.created_at DESC;
ALTER TABLE workspace_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_memberships FORCE ROW LEVEL SECURITY;

-- One row per operator command that changed something (whatserverd contract).
CREATE TABLE contract_operator_acts (
    id           bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at           timestamptz NOT NULL DEFAULT clock_timestamp(),
    operator     text        NOT NULL CHECK (char_length(operator) BETWEEN 1 AND 80),
    act          text        NOT NULL CHECK (act IN ('mode_enforce', 'plan_read', 'member_remove', 'hold_release', 'hold_lift',
                                 'hold_told', 'account_lift', 'account_adopt', 'team_lift', 'team_adopt',
                                 'service_end', 'service_inviter')),
    mode         text        NOT NULL,
    sub          uuid,
    -- The local account, for one with no sub or a service account.
    user_id      uuid,
    workspace_id uuid,
    hold_id      uuid,
    digest       bytea       CHECK (octet_length(digest) = 32)
);

-- mcp_connections, ai_keychain and invites are untouched by this; the
-- column is new here (step 7, not live, adds 'platform_tokens' later).
ALTER TABLE api_keys
    ADD COLUMN revoke_reason text CHECK (revoke_reason IN ('contract', 'orphan_service')),
    ADD CONSTRAINT api_keys_revoke_reason_shape CHECK (revoke_reason IS NULL OR revoked_at IS NOT NULL);
-- The workspace's row first, as in contract_hold_guard: a recovery in flight
-- holds it FOR UPDATE, so the service it keeps is seen.
CREATE FUNCTION api_keys_kept_service() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM 1 FROM tenants WHERE id = NEW.tenant_id FOR KEY SHARE;
    IF EXISTS (SELECT 1 FROM contract_kept_services WHERE tenant_id = NEW.tenant_id AND user_id = NEW.acts_as) THEN
        RAISE EXCEPTION 'this service account is kept only for its keys' USING ERRCODE = 'WS004';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER api_keys_kept_service BEFORE INSERT OR UPDATE OF acts_as, revoked_at, tenant_id ON api_keys
    FOR EACH ROW WHEN (NEW.acts_as IS NOT NULL AND NEW.revoked_at IS NULL) EXECUTE FUNCTION api_keys_kept_service();

ALTER TABLE mcp_connections DROP CONSTRAINT mcp_connections_revoke_reason_check,
    ADD CONSTRAINT mcp_connections_revoke_reason_check CHECK (revoke_reason IN (
    'console', 'reader', 'reuse_detected', 'relay_failed', 'pending_expired', 'expired', 'service_removed',
    'service_disabled', 'member_removed', 'member_disabled', 'access_lost', 'ai_key_deleted', 'replaced', 'idle',
    'credentials_revoked'));

CREATE TABLE contract_closings (
    sub                uuid        PRIMARY KEY,
    -- No foreign key: the row outlives the account.
    user_id            uuid,
    personal_workspace uuid,
    seen_at            timestamptz NOT NULL DEFAULT clock_timestamp(),
    confirmed_at       timestamptz,
    purge_due_at       timestamptz,
    -- Release 2: no purge of the closing's numbers before it is approved.
    approved_at        timestamptz,
    approved_by        text        CHECK (char_length(approved_by) BETWEEN 1 AND 80),
    canceled_at        timestamptz,
    canceled_by        text        CHECK (char_length(canceled_by) BETWEEN 1 AND 80),
    forgotten_at       timestamptz,
    unsubscribed_at    timestamptz,
    CHECK ((confirmed_at IS NULL) = (purge_due_at IS NULL)),
    CHECK ((approved_at IS NULL) = (approved_by IS NULL)),
    CHECK ((canceled_at IS NULL) = (canceled_by IS NULL)),
    CHECK (approved_at IS NULL OR confirmed_at IS NOT NULL),
    CHECK (forgotten_at IS NULL OR (approved_at IS NOT NULL AND canceled_at IS NULL)),
    CHECK (unsubscribed_at IS NULL OR forgotten_at IS NOT NULL)
);

-- What a recovery ended, for the person's own document. One unseen notice
-- per person and kind; a later recovery folds into it.
CREATE TABLE contract_person_notices (
    id        bigint      PRIMARY KEY DEFAULT nextval('device_notices_id_seq'),
    user_id   uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind      text        NOT NULL CHECK (kind IN ('credentials_revoked')),
    -- The platform's credentials_revoked_at that ended them, the latest.
    at        timestamptz NOT NULL,
    -- Counts only: sessions, api_keys, assistants, ai_connections,
    -- ai_provider_keys, service_accounts, service_accounts_kept,
    -- invitations.
    counts    jsonb       NOT NULL CHECK (jsonb_typeof(counts) = 'object'),
    version   bigint      NOT NULL DEFAULT 1 CHECK (version >= 1),
    raised_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    seen_at   timestamptz
);
CREATE UNIQUE INDEX contract_person_notices_unseen ON contract_person_notices (user_id, kind) WHERE seen_at IS NULL;
CREATE INDEX contract_person_notices_user ON contract_person_notices (user_id);
CREATE TRIGGER contract_settings_person_notice AFTER INSERT OR UPDATE OR DELETE ON contract_person_notices
    FOR EACH ROW EXECUTE FUNCTION contract_settings_mark_notice();

ALTER TABLE device_notices DROP CONSTRAINT device_notices_raised_by_kind_check,
    ADD CONSTRAINT device_notices_raised_by_kind_check CHECK (raised_by_kind IN ('person', 'key', 'app'));

ALTER TABLE devices DROP CONSTRAINT devices_pause_cause_check,
    ADD CONSTRAINT devices_pause_cause_check CHECK (pause_cause IN ('person', 'move', 'deletion', 'no_reader'));
-- 0052's body, with no_reader an app's pause too.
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
        NEW.paused_by_kind := CASE WHEN NEW.pause_cause IN ('move', 'deletion', 'no_reader') THEN 'app' END;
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

ALTER TABLE device_transfers ALTER COLUMN actor_id DROP NOT NULL,
    DROP CONSTRAINT device_transfers_actor_id_fkey,
    ADD CONSTRAINT device_transfers_actor_id_fkey FOREIGN KEY (actor_id) REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN command_id uuid CONSTRAINT device_transfers_command_id_key UNIQUE;
ALTER TABLE mcp_outbound DROP CONSTRAINT mcp_outbound_decided_by_fkey,
    ADD CONSTRAINT mcp_outbound_decided_by_fkey FOREIGN KEY (decided_by) REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE contract_commands
    ADD COLUMN act    jsonb,
    ADD COLUMN act_at timestamptz,
    ADD CONSTRAINT contract_commands_act_shape CHECK (
        (act IS NULL) = (act_at IS NULL) AND (act IS NULL OR jsonb_typeof(act) = 'object'));
