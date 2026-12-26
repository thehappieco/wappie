package store

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// What an account's document does to the person: its status, its sessions
// and a recovery (README 6.2). A suspension ends every session, key,
// connection and pending invitation, and keeps memberships, flags and keys:
// nothing is held for it, and an enable gives the person their access back,
// but none of what ended.
//
// Each step runs in the look and in the run (applyRun): it asks reach before
// it writes what a workspace's row guards. Sessions and API keys end in a
// workspace that was left out too. A step sets timesWait when reach refuses
// it a workspace, so the next pass takes the whole again.

// Why an API key was revoked (api_keys.revoke_reason).
const (
	// RevokeReasonContract: a suspension or a recovery.
	RevokeReasonContract = "contract"
	// RevokeReasonOrphanService: it acted as a service account with no
	// membership in its workspace.
	RevokeReasonOrphanService = "orphan_service"
)

// ReasonCredentialsRevoked ends a connection made before its creator's
// recovery (credentials_revoked_at).
const ReasonCredentialsRevoked = "credentials_revoked"

// fromBeforeSQL holds for a session (alias s) of the person $1 that is from
// before $2: its family began before it, or the family's sign-in through the
// provider began to be verified before it (verified_at), however late the
// session itself began. A family with no such moment, another sign-in's or
// one older than 0058, is judged by when it began.
const fromBeforeSQL = `(SELECT least(min(f.created_at), min(f.verified_at)) FROM sessions f WHERE f.user_id = $1 AND f.family_id = s.family_id) < $2`

// sessionsBeforeSQL holds for a live session (alias s) of the person $1
// from before $2 (fromBeforeSQL), or for each of theirs when $2 is null.
const sessionsBeforeSQL = `s.user_id = $1 AND s.revoked_at IS NULL AND s.expires_at > clock_timestamp()
	AND ($2::timestamptz IS NULL OR ` + fromBeforeSQL + `)`

// oldSessionMadeSQL holds for something the person $1 made at the column at
// in the workspace of the column tenant, while a session of theirs there,
// from before $2 (fromBeforeSQL), was alive: such a session goes on making
// things after a recovery until the recovery is applied. An act in a
// workspace the apply left out may have found the session alive until the
// apply committed, up to applyBudget after the end it wrote, so that long
// counts too. An ended session says so for as long as Housekeeping keeps it.
func oldSessionMadeSQL(tenant, at string) string {
	late := ` + interval '` + strconv.FormatInt(applyBudget.Milliseconds(), 10) + ` milliseconds'`
	return `EXISTS (SELECT 1 FROM sessions s WHERE s.user_id = $1 AND s.tenant_id = ` + tenant + `
		AND s.created_at <= ` + at + ` AND s.expires_at > ` + at + ` AND (s.revoked_at IS NULL OR s.revoked_at` + late + ` > ` + at + `)
		AND ` + fromBeforeSQL + `)`
}

// madeBeforeSQL holds for something the person $1 made before $2, or after
// it with a session from before it; for anything of theirs when $2 is null.
func madeBeforeSQL(tenant, at string) string {
	return `($2::timestamptz IS NULL OR ` + at + ` < $2 OR ` + oldSessionMadeSQL(tenant, at) + `)`
}

// credential is one thing a person made, or one of their sessions.
type credential struct {
	tenant, id uuid.UUID
	// late: made at or after the time, by a session from before it.
	late bool
}

// connRef is a connection to end.
type connRef struct {
	credential
	key          uuid.UUID
	kind, reader string
}

// credentialTargets is what a person made that a time ends.
type credentialTargets struct {
	// keys are their own live API keys; a connection's counts as its
	// connection.
	keys []credential
	// connections are their live MCP and AI connections.
	connections []connRef
	// invites are their invitations still pending: a code from before would
	// still let someone in.
	invites []credential
	// keychain are their saved AI keys.
	keychain []credential
	// services are the standing service accounts they invited, by the
	// invitation's time, but those already kept.
	services []credential
}

// credentialTargetsTx reads what user made that a recovery at at ends:
// enforce ends it, and observe counts it. tenants are their workspaces, for
// the saved AI keys. It leaves the transaction scoped to no workspace.
func credentialTargetsTx(ctx context.Context, tx pgx.Tx, user uuid.UUID, tenants []uuid.UUID, at time.Time) (credentialTargets, error) {
	t, err := madeTargetsTx(ctx, tx, user, &at)
	if err != nil {
		return t, err
	}
	sorted := slices.Clone(tenants)
	slices.SortFunc(sorted, compareIDs)
	items := []uuid.UUID{}
	for _, ws := range slices.Compact(sorted) {
		if err := scope(ctx, tx, ws, uuid.Nil); err != nil {
			return t, err
		}
		found, err := savedKeysTx(ctx, tx, ws, user, &at)
		if err != nil {
			return t, err
		}
		t.keychain = append(t.keychain, found...)
		for _, k := range found {
			items = append(items, k.id)
		}
	}
	// A connection made since that uses a saved AI key about to go ends
	// with it (emptyKeychainTx).
	if len(items) > 0 {
		more, err := connectionsTx(ctx, tx, `c.created_by = $1 AND NOT `+madeBeforeSQL("c.tenant_id", "c.created_at")+` AND c.kind = 'ai'
			AND EXISTS (SELECT 1 FROM jsonb_each(c.ai_config->'keys') k WHERE k.value->>'keychain_id' = ANY (SELECT x::text FROM unnest($3::uuid[]) x))`,
			user, &at, items)
		if err != nil {
			return t, err
		}
		for _, c := range more {
			c.late = false
			t.connections = append(t.connections, c)
		}
	}
	invited, err := credentialsOfTx(ctx, tx, `SELECT i.tenant_id, i.user_id, i.invited_at >= $2 FROM contract_service_inviters i
		WHERE i.invited_by = $1 AND `+madeBeforeSQL("i.tenant_id", "i.invited_at")+`
		  AND NOT EXISTS (SELECT 1 FROM contract_kept_services k WHERE k.tenant_id = i.tenant_id AND k.user_id = i.user_id)
		ORDER BY i.tenant_id, i.user_id`, user, &at)
	if err != nil {
		return t, err
	}
	for _, s := range invited {
		if err := scope(ctx, tx, s.tenant, uuid.Nil); err != nil {
			return t, err
		}
		// An active member with no deadline, and no connection's account.
		var standing bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM workspace_memberships m
			WHERE m.tenant_id = $1 AND m.user_id = $2 AND m.status = 'active' AND m.expires_at IS NULL AND m.role = 'service'
			  AND NOT EXISTS (SELECT 1 FROM mcp_connections c WHERE c.service_user_id = m.user_id))`, s.tenant, s.id).Scan(&standing); err != nil {
			return t, err
		}
		if standing {
			t.services = append(t.services, s)
		}
	}
	return t, scope(ctx, tx, uuid.Nil, uuid.Nil)
}

// savedKeysTx reads the saved AI keys user made in workspace that a
// recovery at at ends, or with nil each of them. tx is scoped to the workspace.
func savedKeysTx(ctx context.Context, tx pgx.Tx, workspace, user uuid.UUID, at *time.Time) ([]credential, error) {
	return credentialsOfTx(ctx, tx, `SELECT k.tenant_id, k.id, coalesce(k.created_at >= $2, false) FROM ai_keychain k
		WHERE k.user_id = $1 AND k.tenant_id = $3 AND k.deleted_at IS NULL AND `+madeBeforeSQL("k.tenant_id", "k.created_at")+`
		ORDER BY k.id`, user, at, workspace)
}

// madeTargetsTx reads the API keys, connections and pending invitations
// that a time of user's account ends: with nil, a suspension's, each of
// them.
func madeTargetsTx(ctx context.Context, tx pgx.Tx, user uuid.UUID, at *time.Time) (credentialTargets, error) {
	var t credentialTargets
	var err error
	if t.keys, err = credentialsOfTx(ctx, tx, `SELECT k.tenant_id, k.id, coalesce(k.created_at >= $2, false) FROM api_keys k
		WHERE (k.created_by = $1 OR k.acts_as = $1) AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > clock_timestamp())
		  AND NOT EXISTS (SELECT 1 FROM mcp_connections c WHERE c.api_key_id = k.id) AND `+madeBeforeSQL("k.tenant_id", "k.created_at")+`
		ORDER BY k.tenant_id, k.id`, user, at); err != nil {
		return t, err
	}
	if t.connections, err = connectionsTx(ctx, tx, `c.created_by = $1 AND `+madeBeforeSQL("c.tenant_id", "c.created_at"), user, at); err != nil {
		return t, err
	}
	t.invites, err = credentialsOfTx(ctx, tx, `SELECT i.tenant_id, i.id, coalesce(i.created_at >= $2, false) FROM invites i
		WHERE i.created_by = $1 AND i.completed_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > clock_timestamp()
		  AND `+madeBeforeSQL("i.tenant_id", "i.created_at")+` ORDER BY i.tenant_id, i.id`, user, at)
	return t, err
}

func credentialsOfTx(ctx context.Context, tx pgx.Tx, query string, args ...any) ([]credential, error) {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (credential, error) {
		var c credential
		err := row.Scan(&c.tenant, &c.id, &c.late)
		return c, err
	})
}

// connectionsTx reads the live connections (alias c) where holds for, $2
// being a time.
func connectionsTx(ctx context.Context, tx pgx.Tx, where string, args ...any) ([]connRef, error) {
	rows, err := tx.Query(ctx, `SELECT c.tenant_id, c.id, coalesce(c.created_at >= $2, false), c.api_key_id, c.kind, c.reader FROM mcp_connections c
		WHERE c.status IN ('pending', 'active', 'reseal') AND `+where+` ORDER BY c.tenant_id, c.id`, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (connRef, error) {
		var c connRef
		err := row.Scan(&c.tenant, &c.id, &c.late, &c.key, &c.kind, &c.reader)
		return c, err
	})
}

// targets reads what the run's two times end of what the person made, once
// and before any step: under the locks, and with every session still as it
// was.
func (r *applyRun) targets(ctx context.Context) error {
	r.before, r.recovery = nil, nil
	if r.doc.Status == "active" && risen(r.acct.disabledAt, r.acct.appliedDisabledAt) {
		t, err := madeTargetsTx(ctx, r.tx, r.user, r.acct.disabledAt)
		if err != nil {
			return err
		}
		r.before = &t
	}
	if !risen(r.acct.credentialsAt, r.acct.appliedCredentialsAt) {
		return nil
	}
	tenants := make([]uuid.UUID, 0, len(r.members))
	for id := range r.members {
		tenants = append(tenants, id)
	}
	t, err := credentialTargetsTx(ctx, r.tx, r.user, tenants, *r.acct.credentialsAt)
	r.recovery = &t
	return err
}

// recoverSaved gives a recovery the saved AI keys it names that the person,
// coming back to a workspace, still has there: a removal by Wappie's own
// console, or a held one, leaves them, and a recovery applied while the
// person was out looked only where they were (targets).
func (r *applyRun) recoverSaved(ctx context.Context, workspace uuid.UUID) error {
	if r.acct.credentialsAt == nil {
		return nil
	}
	if err := r.inWorkspace(ctx, workspace); err != nil {
		return err
	}
	items, err := savedKeysTx(ctx, r.tx, workspace, r.user, r.acct.credentialsAt)
	if err != nil || len(items) == 0 {
		return err
	}
	if r.recovery == nil {
		r.recovery = &credentialTargets{}
	}
	r.recovery.keychain = append(r.recovery.keychain, items...)
	return nil
}

// rest is those of items that no earlier step of this apply ended: by name,
// or with everything the person had in a workspace they left. A plan, where
// each is still alive, then counts what the run does.
func (r *applyRun) rest(items []credential) []credential {
	out := make([]credential, 0, len(items))
	over := r.over()
	for _, c := range items {
		if !over[c.id] && !r.lost[c.tenant] {
			out = append(out, c)
		}
	}
	return out
}

// over is what an earlier step ended by name: of this apply, or, in a plan,
// of anyone's.
func (r *applyRun) over() map[uuid.UUID]bool {
	if r.st.sim != nil {
		return r.st.sim.ended
	}
	return r.ended
}

// restNotDemoted is rest for what a demotion ends too: the person's sessions
// and invitations of that workspace.
func (r *applyRun) restNotDemoted(items []credential) []credential {
	return slices.DeleteFunc(r.rest(items), func(c credential) bool { return r.demoted[c.tenant] })
}

// end notes that a step ends items, and returns their ids.
func (r *applyRun) end(items []credential) []uuid.UUID {
	ids := make([]uuid.UUID, 0, len(items))
	for _, c := range items {
		r.ended[c.id] = true
		ids = append(ids, c.id)
	}
	r.st.sim.end(ids...)
	return ids
}

func countLate(items []credential) (n int64) {
	for _, c := range items {
		if c.late {
			n++
		}
	}
	return n
}

// status suspends or enables the person as the document says. A disabled or
// closed account's disable stays whose it is, and whatever of theirs still
// lives ends: what a workspace left out kept, or a session older than an
// operator's disable. An operator's disable is never lifted.
func (r *applyRun) status(ctx context.Context) error {
	if r.doc.Status != "active" {
		suspend := r.userStatus == "active"
		if suspend {
			if err := r.setStatus(ctx, "disabled"); err != nil {
				return err
			}
		}
		return r.endAll(ctx, suspend)
	}
	switch {
	case r.userStatus == "active":
		return nil
	case r.disabledBy != "contract":
		r.out.OperatorDisable = true
		r.out.add(ApplyAction{Kind: ApplyOperatorDisable, User: r.user})
		return nil
	case !enableProven(r.acct, r.doc):
		r.hold(HeldEnableUnproven, uuid.Nil)
		return nil
	}
	r.out.add(ApplyAction{Kind: ApplyAccountEnabled, User: r.user})
	return r.setStatus(ctx, "active")
}

// enableProven reports whether the document that says active also carries
// the latest disable Wappie saw. One restored from before the disable has
// an older time or none, and must not undo it (README 7.4).
func enableProven(acct applyAccountRow, doc applyDoc) bool {
	return acct.disabledAt == nil || doc.DisabledAt != nil && !doc.DisabledAt.Before(*acct.disabledAt)
}

// setStatus writes the person's status as the contract's own
// (users_disabled_by), and nothing else in the transaction as it.
func (r *applyRun) setStatus(ctx context.Context, status string) error {
	r.st.sim.account(r.user, status == "active")
	if !r.writes() {
		return nil
	}
	if err := scope(ctx, r.tx, r.identity, uuid.Nil); err != nil {
		return err
	}
	if _, err := r.tx.Exec(ctx, `SELECT set_config('app.contract_apply', 'on', true)`); err != nil {
		return err
	}
	if _, err := r.tx.Exec(ctx, `UPDATE users SET status = $2 WHERE id = $1`, r.user, status); err != nil {
		return err
	}
	_, err := r.tx.Exec(ctx, `SELECT set_config('app.contract_apply', '', true)`)
	return err
}

// endAll ends all of the person's sessions, API keys, connections and
// pending invitations, in every workspace. suspended is this apply's own
// suspension, which is reported with what it ended.
func (r *applyRun) endAll(ctx context.Context, suspended bool) error {
	t, err := madeTargetsTx(ctx, r.tx, r.user, nil)
	if err != nil {
		return err
	}
	sessions, err := r.endSessionsBefore(ctx, nil, true)
	if err != nil {
		return err
	}
	m, err := r.endMade(ctx, t, ReasonMemberDisabled)
	if err != nil {
		return err
	}
	if suspended {
		m.Lost.Sessions = sessions
		r.out.add(ApplyAction{Kind: ApplyAccountSuspended, User: r.user, Lost: m.Lost})
		return nil
	}
	r.reportEnded(sessions, m)
	return nil
}

// reportEnded reports what ended without a suspension: the sessions, then
// the rest.
func (r *applyRun) reportEnded(sessions int64, m madeEnded) {
	if sessions > 0 {
		r.out.add(ApplyAction{Kind: ApplySessionsEnded, User: r.user, Count: sessions})
	}
	if m.Lost != (LossCounts{}) {
		r.out.add(ApplyAction{Kind: ApplyCredentialsStopped, User: r.user, Lost: m.Lost, Window: m.late})
	}
}

// endBefore ends what the person began or made before a disable that was
// lifted between two passes (r.before); the account stays active.
func (r *applyRun) endBefore(ctx context.Context) error {
	sessions, err := r.endSessionsBefore(ctx, r.acct.disabledAt, true)
	if err != nil {
		return err
	}
	m, err := r.endMade(ctx, *r.before, ReasonMemberDisabled)
	if err != nil {
		return err
	}
	r.reportEnded(sessions, m)
	return nil
}

// endSessions ends every session from before at (sessions_revoked_at), and
// nothing else.
func (r *applyRun) endSessions(ctx context.Context, at time.Time) error {
	n, err := r.endSessionsBefore(ctx, &at, r.recovery != nil)
	r.reportEnded(n, madeEnded{})
	return err
}

// endSessionsBefore ends the person's live sessions from before at
// (fromBeforeSQL), or all of them, and counts them. With made, what they made
// ends too, so it asks for the workspaces they were in (reachMakers).
func (r *applyRun) endSessionsBefore(ctx context.Context, at *time.Time, made bool) (int64, error) {
	// A session may be in no workspace yet: the zero id.
	live, err := credentialsOfTx(ctx, r.tx, `SELECT coalesce(s.tenant_id, '00000000-0000-0000-0000-000000000000'), s.id, false
		FROM sessions s WHERE `+sessionsBeforeSQL+` ORDER BY s.id`, r.user, at)
	if err != nil {
		return 0, err
	}
	live = r.restNotDemoted(live)
	if made {
		if err := r.reachMakers(ctx, at); err != nil {
			return 0, err
		}
	}
	ids := r.end(live)
	if r.writes() && len(ids) > 0 {
		if _, err := r.tx.Exec(ctx, `UPDATE sessions SET revoked_at = now() WHERE id = ANY ($1) AND revoked_at IS NULL`, ids); err != nil {
			return 0, err
		}
	}
	return int64(len(ids)), nil
}

// reachMakers asks for each workspace where a session of the person that at
// ends, or ended a moment ago, may still be making something: an act that
// makes a credential takes the workspace's row and then looks at its
// session, so with the row held either its credential is seen here or its
// session is gone. In a workspace left out the session ends all the same,
// and the next pass, which asks for it again, ends what it made meanwhile.
func (r *applyRun) reachMakers(ctx context.Context, at *time.Time) error {
	rows, err := r.tx.Query(ctx, `SELECT DISTINCT s.tenant_id FROM sessions s
		WHERE s.user_id = $1 AND s.tenant_id IS NOT NULL AND s.expires_at > clock_timestamp()
		  AND (s.revoked_at IS NULL OR s.revoked_at > clock_timestamp() - interval '10 minutes')
		  AND ($2::timestamptz IS NULL OR `+fromBeforeSQL+`)
		ORDER BY 1`, r.user, at)
	if err != nil {
		return err
	}
	found, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	for _, ws := range found {
		if !r.lost[ws] && !r.reach(ws) {
			r.timesWait = true
		}
	}
	return nil
}

// madeEnded counts what endMade ended.
type madeEnded struct {
	Lost LossCounts
	// late counts those made after the time by a session from before it.
	late int64
}

// revokeKeys revokes API keys, each named by its id and workspace, and
// returns those it ended. In a workspace the run does not hold it never
// waits for a key's row: a move writes the rows of its person's keys early
// and keeps them to its commit, two minutes later at most, and a suspension
// must not wait for it. Such a key goes with the next pass.
func (r *applyRun) revokeKeys(ctx context.Context, keys []credential) ([]credential, error) {
	if !r.writes() || len(keys) == 0 {
		return keys, nil
	}
	var free, others []uuid.UUID
	for _, k := range keys {
		if r.locked[k.tenant] {
			free = append(free, k.id)
		} else {
			others = append(others, k.id)
		}
	}
	rows, err := r.tx.Query(ctx, `SELECT id FROM api_keys WHERE id = ANY ($1) ORDER BY id FOR NO KEY UPDATE SKIP LOCKED`, others)
	if err != nil {
		return nil, err
	}
	taken, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, err
	}
	free = append(free, taken...)
	ended := make([]credential, 0, len(keys))
	for _, k := range keys {
		if slices.Contains(free, k.id) {
			ended = append(ended, k)
			continue
		}
		r.reach(k.tenant) // says why it waits
		r.timesWait = true
	}
	return ended, revokeKeysTx(ctx, r.tx, free, RevokeReasonContract)
}

// endMade ends what is left of t's API keys, connections (with reason) and
// invitations. The keys go in every workspace, a connection's key included:
// in a workspace left out its assistant stops too, and the connection's row
// waits for the next pass, as a key that another transaction holds does
// (revokeKeys).
func (r *applyRun) endMade(ctx context.Context, t credentialTargets, reason string) (madeEnded, error) {
	var out madeEnded
	conns := map[uuid.UUID][]connRef{}
	invites := map[uuid.UUID][]credential{}
	workspaces := map[uuid.UUID]bool{}
	var connKeys []credential
	for _, c := range t.connections {
		if len(r.rest([]credential{c.credential})) > 0 {
			conns[c.tenant] = append(conns[c.tenant], c)
			workspaces[c.tenant] = true
			connKeys = append(connKeys, credential{tenant: c.tenant, id: c.key})
		}
	}
	for _, i := range r.restNotDemoted(t.invites) {
		invites[i.tenant] = append(invites[i.tenant], i)
		workspaces[i.tenant] = true
	}
	for _, ws := range sortedIDs(workspaces) {
		if !r.reach(ws) {
			r.timesWait = true
			continue
		}
		r.changed[ws] = true
		if err := r.inWorkspace(ctx, ws); err != nil {
			return out, err
		}
		for _, c := range conns[ws] {
			r.end([]credential{c.credential})
			out.Lost.Connections++
			if c.late {
				out.late++
			}
			if !r.writes() {
				continue
			}
			did, err := endMCPConnectionTx(ctx, r.tx, ws, c.id.String(), statusRevoked, reason)
			if err != nil {
				return out, err
			}
			if did {
				r.out.Ended = append(r.out.Ended, EndedConnection{ID: c.id.String(), Reader: c.reader})
			}
		}
		ids := r.end(invites[ws])
		out.Lost.Invites += int64(len(ids))
		out.late += countLate(invites[ws])
		if r.writes() && len(ids) > 0 {
			if _, err := r.tx.Exec(ctx, `UPDATE invites SET revoked_at = now(), secret_ciphertext = NULL
				WHERE id = ANY ($1) AND completed_at IS NULL AND revoked_at IS NULL`, ids); err != nil {
				return out, err
			}
		}
	}
	keys, err := r.revokeKeys(ctx, r.rest(t.keys))
	if err != nil {
		return out, err
	}
	r.end(keys)
	out.Lost.Keys += int64(len(keys))
	out.late += countLate(keys)
	connKeys, err = r.revokeKeys(ctx, connKeys)
	r.end(connKeys)
	return out, err
}

// revokeKeysTx revokes those of the API keys ids that are not yet, with
// reason.
func revokeKeysTx(ctx context.Context, tx pgx.Tx, ids []uuid.UUID, reason string) error {
	_, err := tx.Exec(ctx, `UPDATE api_keys SET revoked_at = now(), revoke_reason = $2 WHERE id = ANY ($1) AND revoked_at IS NULL`, ids, reason)
	return err
}

// stopCredentials ends what the person made before a recovery
// (credentials_revoked_at): their API keys, connections and pending
// invitations, their saved AI keys, and every key acting as a standing
// service account they invited. Such an account is removed, with its
// history row, when an active person holds every key it holds, and is kept
// with no key and no way in otherwise (keepServiceTx). The person's notice
// says how many of each, with the sessions this whole apply ended.
func (r *applyRun) stopCredentials(ctx context.Context) error {
	t := *r.recovery
	m, err := r.endMade(ctx, t, ReasonCredentialsRevoked)
	if err != nil {
		return err
	}
	items := map[uuid.UUID][]credential{}
	workspaces := map[uuid.UUID]bool{}
	for _, k := range r.rest(t.keychain) {
		items[k.tenant] = append(items[k.tenant], k)
		workspaces[k.tenant] = true
	}
	for _, ws := range sortedIDs(workspaces) {
		if !r.reach(ws) {
			r.timesWait = true
			continue
		}
		r.changed[ws] = true
		ids := r.end(items[ws])
		m.Lost.Keychain += int64(len(ids))
		m.late += countLate(items[ws])
		if !r.writes() {
			continue
		}
		if err := r.inWorkspace(ctx, ws); err != nil {
			return err
		}
		ended, _, err := emptyKeychainTx(ctx, r.tx, ws, r.user, ids)
		if err != nil {
			return err
		}
		r.out.Ended = append(r.out.Ended, ended...)
	}
	var removed, kept, serviceKeys int64
	for _, s := range t.services {
		if !r.reach(s.tenant) {
			r.timesWait = true
			continue
		}
		r.changed[s.tenant] = true
		stays, keys, err := r.stopService(ctx, s)
		if err != nil {
			return err
		}
		serviceKeys += keys
		kind := ApplyServiceRemoved
		if stays {
			kind = ApplyServiceKept
			kept++
		} else {
			removed++
		}
		if s.late {
			m.late++
		}
		r.out.add(ApplyAction{Kind: kind, Workspace: s.tenant, User: s.id})
	}
	m.Lost.Keys += serviceKeys
	if m.Lost != (LossCounts{}) || removed+kept > 0 {
		r.out.add(ApplyAction{Kind: ApplyCredentialsStopped, User: r.user, Lost: m.Lost, Services: removed + kept, Window: m.late})
	}
	if !r.writes() {
		return nil
	}
	// What a suspension or a lifted disable of the same apply ended first
	// is the recovery's as well.
	n := RecoveryCounts{Sessions: r.out.Counts.Sessions, APIKeys: serviceKeys + r.countEnded(t.keys), Invitations: r.countEnded(t.invites),
		AIProviderKeys: m.Lost.Keychain, ServiceAccounts: removed, ServiceAccountsKept: kept}
	for _, c := range t.connections {
		if !r.ended[c.id] {
			continue
		}
		if c.kind == KindAI {
			n.AIConnections++
		} else {
			n.Assistants++
		}
	}
	return raiseRecoveryNoticeTx(ctx, r.tx, r.user, *r.acct.credentialsAt, n)
}

// countEnded counts those of items that a step of this apply ended by name.
func (r *applyRun) countEnded(items []credential) (n int64) {
	for _, c := range items {
		if r.ended[c.id] {
			n++
		}
	}
	return n
}

// stopService stops one standing service account: kept says it stays only
// for its keys, and keys counts the live ones revoked.
func (r *applyRun) stopService(ctx context.Context, s credential) (kept bool, keys int64, err error) {
	if err := r.inWorkspace(ctx, s.tenant); err != nil {
		return false, 0, err
	}
	// The person's own keys acting as it ended in an earlier step.
	rows, err := r.tx.Query(ctx, `SELECT id FROM api_keys WHERE tenant_id = $1 AND acts_as = $2 AND revoked_at IS NULL
			AND (expires_at IS NULL OR expires_at > clock_timestamp()) AND id <> ALL ($3) AND NOT ($4 AND created_by = $5)`,
		s.tenant, s.id, sortedIDs(r.over()), r.lost[s.tenant], r.user)
	if err != nil {
		return false, 0, err
	}
	live, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return false, 0, err
	}
	keys = int64(len(live))
	stranded, err := humanStrandedAfterTx(ctx, r.tx, r.st.sim, s.tenant, s.id)
	if err != nil {
		return false, 0, err
	}
	kept = len(stranded) > 0
	r.st.sim.end(live...)
	if !kept {
		r.st.sim.stop(s.id)
	}
	switch {
	case !r.writes():
		return kept, keys, nil
	case kept:
		err = keepServiceTx(ctx, r.tx, s.tenant, s.id, r.sub)
	default:
		if err = revokeServiceKeysTx(ctx, r.tx, s.tenant, s.id); err == nil {
			err = removeStandingServiceTx(ctx, r.tx, s.tenant, s.id)
		}
	}
	return kept, keys, err
}

var (
	// ErrNotSuspended is a lift of an account or a team that is active.
	ErrNotSuspended = errors.New("store: this is not suspended")
	// ErrNotByDocument is an adoption of what no document suspended.
	ErrNotByDocument = errors.New("store: no document suspended this")
	// ErrStillSuspended refuses a lift at enforce that the next pass would
	// undo: the platform's document still asks for the suspension.
	ErrStillSuspended = errors.New("store: at enforce the platform's document still suspends this")
)

// LiftSuspension makes sub's account active again, whoever disabled it, for
// the operator by. Nothing that ended comes back. At enforce it is refused
// while the stored document says disabled or closed (ErrStillSuspended). An
// open closing refuses it in every mode (ErrClosingOpen): CancelClosing ends
// both. ErrNotFound for a sub Wappie does not hold.
func (c *Contract) LiftSuspension(ctx context.Context, sub uuid.UUID, by string) error {
	return c.setSuspension(ctx, sub, by, "account_lift", func(st applyState, doc *applyDoc, status, _ string) (string, error) {
		switch {
		case status == "active":
			return "", ErrNotSuspended
		case st.mode == ContractEnforce && doc != nil && doc.Status != "active":
			return "", ErrStillSuspended
		}
		return "active", nil
	})
}

// AdoptSuspension makes the suspension of sub's account the operator by's:
// still disabled, and no document lifts it.
func (c *Contract) AdoptSuspension(ctx context.Context, sub uuid.UUID, by string) error {
	return c.setSuspension(ctx, sub, by, "account_adopt", func(_ applyState, _ *applyDoc, _, disabledBy string) (string, error) {
		if disabledBy != "contract" {
			return "", ErrNotByDocument
		}
		// Written outside the apply's setting, it is the operator's
		// (users_disabled_by).
		return "disabled", nil
	})
}

// setSuspension writes the status decide answers, in an apply's lock order.
func (c *Contract) setSuspension(ctx context.Context, sub uuid.UUID, by, act string,
	decide func(st applyState, doc *applyDoc, status, disabledBy string) (string, error)) error {
	return c.applyTx(ctx, operatorLockTimeout, false, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		_, doc, err := accountTx(ctx, tx, st, sub)
		if err != nil {
			return err
		}
		closing, err := closingTx(ctx, tx, sub, true)
		if err != nil {
			return err
		}
		var user, identity uuid.UUID
		err = tx.QueryRow(ctx, `SELECT pi.user_id, l.tenant_id FROM platform_identities pi JOIN user_logins l ON l.user_id = pi.user_id
			WHERE pi.sub = $1`, sub).Scan(&user, &identity)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := lockPasskeyRegistration(ctx, tx, user); err != nil {
			return err
		}
		if err := scope(ctx, tx, identity, uuid.Nil); err != nil {
			return err
		}
		var status, disabledBy string
		if err := tx.QueryRow(ctx, `SELECT status, coalesce(disabled_by, '') FROM users WHERE id = $1 FOR UPDATE`, user).Scan(&status, &disabledBy); err != nil {
			return err
		}
		if act == "account_lift" && status != "active" && closing != nil && closing.Open() && closing.User != nil && *closing.User == user {
			return ErrClosingOpen
		}
		if status, err = decide(st, doc, status, disabledBy); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET status = $2 WHERE id = $1`, user, status); err != nil {
			return err
		}
		return recordOperatorActTx(ctx, tx, operatorAct{operator: by, act: act, mode: st.mode, sub: &sub, user: &user})
	})
}

// LiftTeamSuspension makes a suspended team active again, whoever suspended
// it, for the operator by. At enforce it is refused while the platform's
// record of the team says closed (ErrStillSuspended). ErrNotFound for a
// workspace that is no team here.
func (c *Contract) LiftTeamSuspension(ctx context.Context, workspace uuid.UUID, by string) error {
	return c.setTeamSuspension(ctx, workspace, by, "team_lift", "active", func(mode, record, _ string) error {
		if mode == ContractEnforce && record == "closed" {
			return ErrStillSuspended
		}
		return nil
	})
}

// AdoptTeamSuspension makes a team's suspension the operator by's: still
// suspended, and no document reopens it.
func (c *Contract) AdoptTeamSuspension(ctx context.Context, workspace uuid.UUID, by string) error {
	return c.setTeamSuspension(ctx, workspace, by, "team_adopt", "suspended", func(_, _, applied string) error {
		if applied != "closed" {
			return ErrNotByDocument
		}
		return nil
	})
}

// setTeamSuspension writes a suspended team's status and forgets that a
// document suspended it, unless allowed refuses: it is asked with the mode,
// the record's status and the one applied.
func (c *Contract) setTeamSuspension(ctx context.Context, workspace uuid.UUID, by, act, status string, allowed func(mode, record, applied string) error) error {
	return c.applyTx(ctx, operatorLockTimeout, false, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		var record, applied string
		err := tx.QueryRow(ctx, `SELECT coalesce(status, ''), coalesce(applied_status, '') FROM contract_workspaces WHERE workspace_id = $1 FOR UPDATE`,
			workspace).Scan(&record, &applied)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var was string
		err = tx.QueryRow(ctx, `SELECT status FROM tenants WHERE id = $1 AND kind = 'team' FOR UPDATE`, workspace).Scan(&was)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return ErrNotFound
		case err != nil:
			return err
		case was != "suspended":
			return ErrNotSuspended
		}
		if err := allowed(st.mode, record, applied); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE tenants SET status = $2 WHERE id = $1`, workspace, status); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE contract_workspaces SET applied_status = NULL WHERE workspace_id = $1`, workspace); err != nil {
			return err
		}
		if err := workspacesChangedTx(ctx, tx, workspace); err != nil {
			return err
		}
		return recordOperatorActTx(ctx, tx, operatorAct{operator: by, act: act, mode: st.mode, workspace: &workspace})
	})
}
