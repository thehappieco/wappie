package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"whatserver2/internal/blob"
	"whatserver2/internal/obs"
)

// The end of an approved closing (contract_closings.go), once its numbers
// are purged: what the person left in other workspaces is cleaned, one
// workspace at a time, and then the personal workspace and the person are
// deleted, with everything the platform's contract kept of either.
//
// Users have forced row security by their home, the workspace of
// user_logins, and a workspace's rows by that workspace: a statement in
// another scope finds nothing and says nothing. So each names its scope, and
// one that must hit one row fails unless it did.

// keyEnd is what a closing does with a row that names its person.
type keyEnd string

const (
	// keyNull: CleanClosing takes the person's id out of the row.
	keyNull keyEnd = "null"
	// keyDelete: CleanClosing deletes the row, which is of the person or of
	// an assistant they made.
	keyDelete keyEnd = "delete"
	// keyStops: in another workspace no such row may be left; one stops the
	// forgetting.
	keyStops keyEnd = "stops"
	// keyPerson: the row is the person's own and goes with their account.
	keyPerson keyEnd = "person"
	// keyService names an assistant's service account, which goes after its
	// assistant.
	keyService keyEnd = "service"
)

// userKey is one foreign key to users.
type userKey struct {
	table, column string
	end           keyEnd
	// workspace is the column with the row's workspace, "" for a row of no
	// workspace.
	workspace string
	// only narrows the rows of another workspace.
	only string
}

// userKeys is every foreign key to users, those to delete in the order
// CleanClosing deletes them; TestEveryKeyToUsersIsListed compares it with
// the database's.
var userKeys = []userKey{
	// With a team's assistant go its sends, its chats and its usage.
	{"mcp_connections", "created_by", keyDelete, "tenant_id", ""},
	// The key of another person's assistant goes with that assistant.
	{"api_keys", "acts_as", keyDelete, "tenant_id", `NOT EXISTS (SELECT 1 FROM mcp_connections c WHERE c.api_key_id = x.id)`},
	{"mcp_connection_seen", "user_id", keyDelete, "tenant_id", ""},
	{"ai_keychain", "user_id", keyDelete, "tenant_id", ""},
	{"workspace_member_history", "user_id", keyDelete, "tenant_id", ""},

	{"tenants", "mcp_switched_by", keyNull, "id", ""},
	{"api_keys", "created_by", keyNull, "tenant_id", ""},
	{"devices", "deleted_by", keyNull, "tenant_id", ""},
	{"devices", "paused_by_user", keyNull, "tenant_id", ""},
	{"device_key_grants", "granted_by", keyNull, "tenant_id", ""},
	{"device_transfers", "actor_id", keyNull, "source_workspace_id", ""},
	{"mcp_outbound", "decided_by", keyNull, "tenant_id", ""},
	{"device_notices", "raised_by", keyNull, "tenant_id", ""},
	{"item_events", "actor_user_id", keyNull, "tenant_id", ""},
	{"contract_holds", "user_id", keyNull, "workspace_id", `x.closed_at IS NOT NULL`},
	heldGiver,
	{"contract_service_inviters", "invited_by", keyNull, "tenant_id", ""},

	{"device_key_grants", "user_id", keyStops, "tenant_id", ""},
	{"device_permissions", "user_id", keyStops, "tenant_id", ""},
	{"reader_preferences", "user_id", keyStops, "tenant_id", ""},
	{"workspace_memberships", "user_id", keyStops, "tenant_id", ""},

	{"tenants", "personal_owner_id", keyPerson, "", ""},
	{"user_logins", "user_id", keyPerson, "", ""},
	{"sessions", "user_id", keyPerson, "", ""},
	{"user_passkeys", "user_id", keyPerson, "", ""},
	{"passkey_challenges", "user_id", keyPerson, "", ""},
	{"invites", "created_by", keyPerson, "", ""},
	{"invites", "claimed_by", keyPerson, "", ""},
	{"platform_identities", "user_id", keyPerson, "", ""},
	{"platform_wraps", "user_id", keyPerson, "", ""},
	{"platform_login_tickets", "user_id", keyPerson, "", ""},
	{"contract_person_notices", "user_id", keyPerson, "", ""},

	{"mcp_connections", "service_user_id", keyService, "", ""},
}

// rows is the FROM and WHERE of the person's rows ($2) of a key in the
// workspace $1.
func (k userKey) rows() string {
	q := k.table + ` x WHERE x.` + k.workspace + ` = $1 AND x.` + k.column + ` = $2`
	if k.only != "" {
		q += ` AND ` + k.only
	}
	return q
}

// codeEventSQL holds for an event x with the sub $3 on it that housekeeping
// may keep for as long as its number lives (DeletionHousekeeping). Any other
// goes by its 30 days.
const codeEventSQL = `x.type IN ('linked', 'identity_updated') AND (x.actor_sub = $3 OR $3 = ANY (x.reader_subs) OR $2 = ANY (x.reader_user_ids))`

// waitingAssistantSQL holds for a connection c that still lives, or whose
// reader was not told of its end and is told for a day (Unnotified).
const waitingAssistantSQL = `(c.status IN ('pending', 'active', 'reseal') OR
	c.reader_notified_at IS NULL AND coalesce(c.revoked_at, c.expires_at) > clock_timestamp() - interval '1 day')`

// ClosingTraces are what names a closing's person in another workspace.
type ClosingTraces struct {
	Workspace uuid.UUID
	// Waiting are the assistants they made that still live, or whose reader
	// is still to be told of their end: the workspace is cleaned after them.
	Waiting int
	// Left are the columns, as table.column.
	Left []string
}

// closingTracesTx reads them in every workspace but the personal one, each
// in its own scope.
func closingTracesTx(ctx context.Context, tx pgx.Tx, user, sub, personal uuid.UUID) ([]ClosingTraces, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM tenants WHERE id <> $1 ORDER BY id`, personal)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, err
	}
	var out []ClosingTraces
	for _, id := range ids {
		t, err := workspaceTracesTx(ctx, tx, id, user, sub)
		if err != nil {
			return nil, err
		}
		if t.Waiting > 0 || len(t.Left) > 0 {
			out = append(out, t)
		}
	}
	return out, nil
}

func workspaceTracesTx(ctx context.Context, tx pgx.Tx, workspace, user, sub uuid.UUID) (ClosingTraces, error) {
	t := ClosingTraces{Workspace: workspace}
	if err := scope(ctx, tx, workspace, uuid.Nil); err != nil {
		return t, err
	}
	var names []string
	found := func(name, rows string) {
		names = append(names, `CASE WHEN EXISTS (SELECT 1 FROM `+rows+`) THEN '`+name+`' END`)
	}
	for _, k := range userKeys {
		if k.workspace == "" {
			continue
		}
		if k.end == keyDelete {
			// One that is not deleted stops the forgetting.
			k.only = ""
		}
		found(k.table+"."+k.column, k.rows())
	}
	found("ai_usage_daily.requester_id", `ai_usage_daily x WHERE x.tenant_id = $1 AND x.requester_id = $2`)
	found("contract_kept_services.sub", `contract_kept_services x WHERE x.tenant_id = $1 AND x.sub = $3`)
	found("item_events.actor_sub", `item_events x WHERE x.tenant_id = $1 AND `+codeEventSQL)
	err := withQuarantine(ctx, tx, func() error {
		return tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM mcp_connections c WHERE c.tenant_id = $1 AND c.created_by = $2 AND `+waitingAssistantSQL+`),
			array_remove(ARRAY[`+strings.Join(names, ",\n")+`], NULL)`, workspace, user, sub).Scan(&t.Waiting, &t.Left)
	})
	return t, err
}

// ClosingTraces lists what is left of sub's person in other workspaces, for
// CleanClosing.
func (c *Contract) ClosingTraces(ctx context.Context, sub uuid.UUID) (out []ClosingTraces, err error) {
	err = readOnly(ctx, c, func(tx pgx.Tx) error {
		st, err := applyStateTx(ctx, tx, false, false)
		if err != nil {
			return err
		}
		s, err := closingStepTx(ctx, tx, st, sub)
		if err != nil {
			return err
		}
		out, err = closingTracesTx(ctx, tx, s.user, sub, s.personal)
		return err
	})
	return out, err
}

// ClosingCleaned is what CleanClosing did in one workspace.
type ClosingCleaned struct {
	Loss ClosingLoss
	// Ended are other people's assistants that ended with a saved AI key of
	// the person: their readers are to be told.
	Ended []EndedConnection
}

// ClosingLoss is what a workspace loses with a person: the AI keys they
// saved there, and the assistants they made, with what those sent and used.
type ClosingLoss struct {
	Workspace                          uuid.UUID
	SavedKeys, Assistants, Sends, Used int64
}

// closingLossTx counts them in the workspace.
func closingLossTx(ctx context.Context, tx pgx.Tx, workspace, user uuid.UUID) (ClosingLoss, error) {
	l := ClosingLoss{Workspace: workspace}
	if err := scope(ctx, tx, workspace, uuid.Nil); err != nil {
		return l, err
	}
	err := tx.QueryRow(ctx, `WITH mine AS (SELECT id FROM mcp_connections WHERE tenant_id = $1 AND created_by = $2)
		SELECT (SELECT count(*) FROM ai_keychain WHERE tenant_id = $1 AND user_id = $2 AND deleted_at IS NULL), (SELECT count(*) FROM mine),
			(SELECT count(*) FROM mcp_outbound WHERE tenant_id = $1 AND connection_id IN (SELECT id FROM mine)),
			(SELECT count(*) FROM ai_usage_daily WHERE tenant_id = $1 AND authorization_id IN (SELECT id FROM mine))`, workspace, user).
		Scan(&l.SavedKeys, &l.Assistants, &l.Sends, &l.Used)
	return l, err
}

// CleanClosing takes sub's person out of one other workspace, before their
// account goes: the AI keys they saved there and the assistants they made
// are deleted, and their id leaves every other row, which stays the
// workspace's. Only for an approved closing whose date passed, whose gate is
// open and that has no number left, and not while an assistant of theirs
// there lives or its reader is still to be told: ErrClosingWaits. A person
// still a member there, or with a number's key there, is left alone too.
func (c *Contract) CleanClosing(ctx context.Context, sub, workspace uuid.UUID) (ClosingCleaned, error) {
	var out ClosingCleaned
	err := c.applyTx(ctx, applyLockTimeout, true, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		out = ClosingCleaned{}
		s, err := closingStepTx(ctx, tx, st, sub)
		if err != nil {
			return err
		}
		if workspace == s.personal {
			return fmt.Errorf("%w: %s is the closing's own workspace", ErrClosingMismatch, workspace)
		}
		goes, err := s.goesTx(ctx, tx)
		if err != nil {
			return err
		}
		n, err := closingCountsTx(ctx, tx, s.personal)
		if err != nil {
			return err
		}
		if !goes || n.Live+n.Deleted > 0 {
			return ErrClosingWaits
		}
		if err := closingWorkspaceTx(ctx, tx, st, workspace); err != nil {
			return err
		}
		was, err := workspaceTracesTx(ctx, tx, workspace, s.user, sub)
		if err != nil {
			return err
		}
		if was.Waiting > 0 || slices.ContainsFunc(userKeys, func(k userKey) bool {
			return k.end == keyStops && slices.Contains(was.Left, k.table+"."+k.column)
		}) {
			return ErrClosingWaits
		}
		if out.Loss, err = closingLossTx(ctx, tx, workspace, s.user); err != nil {
			return err
		}
		if out.Ended, _, err = emptyKeychainTx(ctx, tx, workspace, s.user, nil); err != nil {
			return err
		}
		return withQuarantine(ctx, tx, func() error { return cleanWorkspaceTx(ctx, tx, workspace, s.user, sub) })
	})
	if err != nil {
		return ClosingCleaned{}, err
	}
	obs.LoggerFrom(ctx).Info("contract closing: a workspace is cleaned", "sub", sub, "workspace", workspace, "saved_keys", out.Loss.SavedKeys,
		"assistants", out.Loss.Assistants, "sends", out.Loss.Sends, "usage", out.Loss.Used, "ended", len(out.Ended))
	return out, nil
}

func cleanWorkspaceTx(ctx context.Context, tx pgx.Tx, workspace, user, sub uuid.UUID) error {
	for _, k := range userKeys {
		var q string
		switch k.end {
		case keyDelete:
			q = `DELETE FROM ` + k.rows()
		case keyNull:
			q = `UPDATE ` + strings.Replace(k.rows(), ` WHERE `, ` SET `+k.column+` = NULL WHERE `, 1)
		default:
			continue
		}
		if _, err := tx.Exec(ctx, q, workspace, user); err != nil {
			return fmt.Errorf("store: clean %s.%s: %w", k.table, k.column, err)
		}
	}
	// What they asked of other people's assistants stays in the workspace's
	// sums: the id is part of the row's key, so one of nobody replaces it.
	if _, err := tx.Exec(ctx, `UPDATE ai_usage_daily SET requester_id = $3 WHERE tenant_id = $1 AND requester_id = $2`, workspace, user, uuid.New()); err != nil {
		return err
	}
	// A service account their recovery stopped stays the workspace's, kept
	// for nobody (KeptService.Sub).
	if _, err := tx.Exec(ctx, `UPDATE contract_kept_services SET sub = $3 WHERE tenant_id = $1 AND sub = $2`, workspace, sub, uuid.Nil); err != nil {
		return err
	}
	// One the contract still owes the platform is left until it went.
	_, err := tx.Exec(ctx, `UPDATE item_events x SET actor_sub = nullif(actor_sub, $3), reader_subs = array_remove(reader_subs, $3),
			reader_user_ids = array_remove(reader_user_ids, $2)
		WHERE x.tenant_id = $1 AND `+codeEventSQL+` AND NOT EXISTS (SELECT 1 FROM `+owedFromSQL+` WHERE e.seq = x.seq AND `+owedEventSQL+`)`,
		workspace, user, sub)
	return err
}

// closingAnswer is a signed answer of the platform about a closing.
type closingAnswer struct {
	generation *uuid.UUID
	version    *int64
	at         *time.Time
}

// outlivedTx is the answer that confirmed sub's closing, for one that
// outlived the platform's record of it: for 13 months the platform answers
// that the account is closed, and then not_found, which says nothing and
// takes the stored version away (Unfollowed). Only an open hold makes a
// closing last so long, so this is for an emptied account alone (scrubTx),
// whose stored document still says closed. nil for any other.
func outlivedTx(ctx context.Context, tx pgx.Tx, sub uuid.UUID) (*closingAnswer, error) {
	var a closingAnswer
	err := tx.QueryRow(ctx, `SELECT (a.doc->>'generation')::uuid, (a.doc->>'version')::bigint, cl.confirmed_at
		FROM contract_closings cl JOIN contract_accounts a ON a.sub = cl.sub
		WHERE cl.sub = $1 AND `+openClosingSQL+` AND cl.confirmed_at IS NOT NULL AND cl.seen_at < clock_timestamp() - $2::interval
		  AND a.status = 'closed' AND a.version IS NULL AND `+scrubbedClosingSQL, sub, ClosingRetention).Scan(&a.generation, &a.version, &a.at)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &a, err
}

// scrubbedClosingSQL holds for a row cl of contract_closings whose person is
// an emptied account with no workspace of their own.
const scrubbedClosingSQL = `(EXISTS (SELECT 1 FROM user_logins l WHERE l.user_id = cl.user_id AND l.email = 'closed-' || cl.user_id || '@invalid')
	AND NOT EXISTS (SELECT 1 FROM tenants t WHERE t.personal_owner_id = cl.user_id))`

// goesTx reports whether the closing may go on to its end: approved, its
// date passed, its gate open and everything allowed asks. One that outlived
// the platform's record needs no new answer. A look asks the gate's hour of
// the last answer, and not allowed's 5 minutes, which a step asks anew for.
func (s closingStep) goesTx(ctx context.Context, tx pgx.Tx) (bool, error) {
	if s.st.mode == ContractEnforce && s.st.settled() && s.status != "active" && s.ApprovedAt != nil {
		if a, err := outlivedTx(ctx, tx, s.Sub); err != nil || a != nil {
			return err == nil, err
		}
	}
	allowed := s.allowed
	if !s.st.apply {
		allowed = func(context.Context, pgx.Tx) error {
			if s.status == "active" {
				return ErrClosingActive
			}
			return nil
		}
	}
	switch err := allowed(ctx, tx); {
	case errors.Is(err, ErrApplyNeedsEnforce), errors.Is(err, ErrClosingUnsettled), errors.Is(err, ErrClosingUnconfirmed),
		errors.Is(err, ErrClosingContradicted), errors.Is(err, ErrClosingActive):
		return false, nil
	case err != nil:
		return false, err
	}
	var goes bool
	err := tx.QueryRow(ctx, `SELECT cl.purge_due_at <= clock_timestamp() AND `+closingAllowsSQL+` FROM contract_closings cl WHERE cl.sub = $1`, s.Sub).Scan(&goes)
	return err == nil && goes, err
}

// ClosingFilesFor is how old a look at the bucket may be when the person is
// forgotten.
const ClosingFilesFor = 10 * time.Minute

// ClosingFiles is a look at the files under a workspace's prefix.
type ClosingFiles struct {
	Workspace uuid.UUID
	// At is when it began, on the database's clock.
	At time.Time
	// Files are all of them, and Left those no workspace owns or names.
	// Nothing deletes a file by its prefix: an operator decides on those.
	Files, Left int
}

// FileLister lists a bucket (blob.Store).
type FileLister interface {
	List(ctx context.Context, prefix, after string, fn func(blob.ObjectInfo) error) error
}

// ClosingFiles looks for the files of a closing's workspace that the
// database does not know: the orphan pass, which goes by the database, would
// never find them. It only reads.
func (c *Contract) ClosingFiles(ctx context.Context, workspace uuid.UUID, files FileLister) (ClosingFiles, error) {
	out := ClosingFiles{Workspace: workspace}
	if err := c.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&out.At); err != nil {
		return out, err
	}
	var left, batch []string
	owned := func() error {
		rows, err := c.pool.Query(ctx, `SELECT k FROM unnest($1::text[]) k WHERE NOT EXISTS (SELECT 1 FROM storage_object_owners o WHERE o.object_key = k)`, batch)
		if err != nil {
			return err
		}
		unowned, err := pgx.CollectRows(rows, pgx.RowTo[string])
		left, batch = append(left, unowned...), batch[:0]
		return err
	}
	err := files.List(ctx, workspace.String()+"/", "", func(o blob.ObjectInfo) error {
		out.Files++
		if batch = append(batch, o.Key); len(batch) == 1000 {
			return owned()
		}
		return nil
	})
	if err == nil {
		err = owned()
	}
	if err != nil {
		return out, err
	}
	if len(left) > 0 {
		if left, err = c.unnamedFiles(ctx, left); err != nil {
			return out, err
		}
	}
	out.Left = len(left)
	return out, nil
}

// unnamedFiles are those of keys that no attachment of any workspace names.
func (c *Contract) unnamedFiles(ctx context.Context, keys []string) ([]string, error) {
	tenants, err := allTenantIDs(ctx, c.pool)
	if err != nil {
		return nil, err
	}
	err = readOnly(ctx, c, func(tx pgx.Tx) error {
		for _, id := range tenants {
			if err := scope(ctx, tx, id, uuid.Nil); err != nil {
				return err
			}
			if err := withQuarantine(ctx, tx, func() error {
				rows, err := tx.Query(ctx, `SELECT k FROM unnest($1::text[]) k WHERE NOT EXISTS (SELECT 1 FROM media m WHERE m.object_key = k)
					AND NOT EXISTS (SELECT 1 FROM media m WHERE m.content_key = k)`, keys)
				if err != nil {
					return err
				}
				keys, err = pgx.CollectRows(rows, pgx.RowTo[string])
				return err
			}); err != nil {
				return err
			}
		}
		return nil
	})
	return keys, err
}

// errClosingMoving is a number moving out of a closing's workspace.
var errClosingMoving = fmt.Errorf("%w: %s", ErrApplyBusy, HeldWorkspaceMoving)

// blockersTx lists what still keeps the closing's person from being
// forgotten, in a fixed order. files is a look at the bucket, nil when the
// caller did not look: a forgetting then counts it as a blocker, a look
// does not. traces is closingTracesTx's.
func (s closingStep) blockersTx(ctx context.Context, tx pgx.Tx, files *ClosingFiles, traces []ClosingTraces) ([]ClosingBlocker, error) {
	var out []ClosingBlocker
	add := func(blocked bool, b ClosingBlocker) {
		if blocked {
			out = append(out, b)
		}
	}
	goes, err := s.goesTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	add(!goes, BlockerNotAllowed)
	n, err := closingCountsTx(ctx, tx, s.personal)
	if err != nil {
		return nil, err
	}
	add(n.Live+n.Deleted > 0, BlockerNumbersLeft)
	var objects, events bool
	if err := scope(ctx, tx, s.personal, uuid.Nil); err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM storage_objects WHERE tenant_id = $1),
			EXISTS (SELECT 1 FROM item_events WHERE tenant_id = $1 AND ledgered_at IS NULL)
			OR EXISTS (SELECT 1 FROM `+owedFromSQL+` WHERE e.tenant_id = $1 AND `+owedEventSQL+`)`, s.personal).Scan(&objects, &events); err != nil {
		return nil, err
	}
	add(objects, BlockerObjectsLeft)
	if s.Workspace != nil && (files != nil || s.st.apply) {
		looked := false
		if files != nil && files.Workspace == *s.Workspace {
			if err := tx.QueryRow(ctx, `SELECT $1::timestamptz BETWEEN clock_timestamp() - $2::interval AND clock_timestamp()`,
				files.At, ClosingFilesFor).Scan(&looked); err != nil {
				return nil, err
			}
		}
		add(!looked || files.Left > 0, BlockerFilesLeft)
	}
	add(events, BlockerEventsLeft)
	var assistants, member, hold bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mcp_connections c WHERE (c.created_by = $1 OR c.tenant_id = $2) AND `+waitingAssistantSQL+`),
			EXISTS (SELECT 1 FROM contract_holds WHERE user_id = $1 AND closed_at IS NULL)`, s.user, s.personal).Scan(&assistants, &hold); err != nil {
		return nil, err
	}
	add(assistants, BlockerAssistantsLeft)
	if s.personal != uuid.Nil {
		live, err := billingLiveTx(ctx, tx, s.personal)
		if err != nil {
			return nil, err
		}
		add(len(live) > 0, BlockerBillingLive)
		moving, err := moveRunningTx(ctx, tx, s.personal)
		if err != nil {
			return nil, err
		}
		add(moving, BlockerMoving)
	}
	if err := scope(ctx, tx, uuid.Nil, s.user); err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM workspace_memberships WHERE user_id = $1 AND tenant_id <> $2)`, s.user, s.personal).Scan(&member); err != nil {
		return nil, err
	}
	add(member, BlockerStillMember)
	add(slices.ContainsFunc(traces, func(t ClosingTraces) bool { return len(t.Left) > 0 }), BlockerTracesLeft)
	add(hold, BlockerHoldOpen)
	return out, nil
}

// closingLook is the look through every workspace that comes before a
// forgetting. It takes time with their number, so it holds none of an
// apply's locks, but the person's: from the lock to the commit no row can
// name them by a key to users, which is all a forgetting would delete.
type closingLook struct {
	user, personal uuid.UUID
	traces         []ClosingTraces
}

// closingLookTx looks for sub's person. nil, with no look and no lock for longer
// than an apply holds it, for a closing not approved, before its date, or of an
// active account: not_allowed stops the forgetting then.
func closingLookTx(ctx context.Context, tx pgx.Tx, sub uuid.UUID) (*closingLook, error) {
	var l closingLook
	var home uuid.UUID
	err := tx.QueryRow(ctx, `SELECT pi.user_id, l.tenant_id, coalesce(t.id, $2) FROM contract_closings cl
		JOIN platform_identities pi ON pi.sub = cl.sub AND pi.user_id = cl.user_id
		JOIN user_logins l ON l.user_id = pi.user_id LEFT JOIN tenants t ON t.personal_owner_id = pi.user_id
		WHERE cl.sub = $1 AND `+openClosingSQL+` AND cl.approved_at IS NOT NULL AND cl.purge_due_at <= clock_timestamp()`, sub, uuid.Nil).
		Scan(&l.user, &home, &l.personal)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// In a sign-in's order, as closingPersonTx.
	if err := lockPasskeyRegistration(ctx, tx, l.user); err != nil {
		return nil, err
	}
	if err := scope(ctx, tx, home, uuid.Nil); err != nil {
		return nil, err
	}
	var status string
	if err := tx.QueryRow(ctx, `SELECT status FROM users WHERE id = $1 FOR UPDATE`, l.user).Scan(&status); err != nil {
		return nil, fmt.Errorf("store: the closing's person: %w", err)
	}
	if status == "active" {
		return nil, nil
	}
	l.traces, err = closingTracesTx(ctx, tx, l.user, sub, l.personal)
	return &l, err
}

// ClosingEnd is what a ForgetClosing did.
type ClosingEnd struct {
	// Forgotten: nothing of the person is left but the closing's own row.
	Forgotten bool
	// Scrubbed: only an open hold in another workspace still needs the
	// account. Everything else of theirs is gone, their name and address
	// with it.
	Scrubbed bool
	// Blockers are what stopped it, with nothing written; a hold open beside
	// Scrubbed.
	Blockers []ClosingBlocker
}

// ForgetClosing deletes the personal workspace and the person of a closing
// that has nothing else left (blockersTx), and everything the contract kept
// of them but the closing's row. files is a look at the bucket under
// ClosingFilesFor old.
//
// With only an open hold left, which keeps keys that open with this account
// alone, it does the same but for the account: its id, public key and
// platform key stay, disabled, with no name, picture, language or address.
// The hold's end lets a later call delete it.
//
// Everything is one transaction: a blocker, or a statement the database
// refuses, writes nothing. Its look through every workspace comes first
// (closingLook), and one that runs out of time is ErrClosingLook.
func (c *Contract) ForgetClosing(ctx context.Context, sub uuid.UUID, files *ClosingFiles) (ClosingEnd, error) {
	var out ClosingEnd
	var emptied bool
	var look *closingLook
	err := c.applyAfterTx(ctx, applyLockTimeout, false, func(ctx context.Context, tx pgx.Tx) (err error) {
		look, err = closingLookTx(ctx, tx, sub)
		return err
	}, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		out, emptied = ClosingEnd{}, false
		s, err := closingStepTx(ctx, tx, st, sub)
		if err != nil {
			return err
		}
		var traces []ClosingTraces
		if look != nil {
			traces = look.traces
		}
		if out.Blockers, err = s.blockersTx(ctx, tx, files, traces); err != nil {
			return err
		}
		if look == nil && !slices.Contains(out.Blockers, BlockerNotAllowed) || look != nil && (look.user != s.user || look.personal != s.personal) {
			// It became another closing, or an approved one, since the look.
			return ErrApplyBusy
		}
		held := slices.Equal(out.Blockers, []ClosingBlocker{BlockerHoldOpen})
		if len(out.Blockers) > 0 && !held {
			return nil
		}
		if held && s.scrubbed() {
			out.Scrubbed = true
			return nil
		}
		if err := s.forgetWorkspaceTx(ctx, tx); err != nil {
			return err
		}
		if held {
			out.Scrubbed, emptied = true, true
			return s.scrubTx(ctx, tx)
		}
		out.Forgotten = true
		return s.forgetPersonTx(ctx, tx)
	})
	var refused *pgconn.PgError
	switch {
	case errors.Is(err, errClosingMoving):
		return ClosingEnd{Blockers: []ClosingBlocker{BlockerMoving}}, nil
	case errors.As(err, &refused) && !isDeadlock(err):
		obs.LoggerFrom(ctx).Error("contract closing: the database refuses to forget the person; nothing is written", "sub", sub,
			"sqlstate", refused.Code, "table", refused.TableName, "constraint", refused.ConstraintName, "error", err)
		return ClosingEnd{Blockers: []ClosingBlocker{BlockerRefused}}, nil
	case err != nil:
		return ClosingEnd{}, err
	}
	switch {
	case out.Forgotten:
		obs.LoggerFrom(ctx).Info("contract closing: the person is forgotten", "sub", sub)
	case emptied:
		obs.LoggerFrom(ctx).Info("contract closing: only the account is left, for an open hold", "sub", sub)
	}
	return out, nil
}

// contractRows are the contract's tables with rows of a workspace and no
// foreign key to it, contract_workspaces, which takes the sections with it,
// last.
var contractRows = []string{"contract_ent_docs", "contract_ent_brakes", "contract_ent_refusals", "contract_usage_seq", "contract_usage_reports",
	"contract_command_wseq", "contract_link_checks", "contract_workspaces"}

// forgetWorkspaceTx deletes the personal workspace, the service accounts
// that lived in it and the contract's rows of it.
func (s closingStep) forgetWorkspaceTx(ctx context.Context, tx pgx.Tx) error {
	if s.personal != uuid.Nil {
		if err := scope(ctx, tx, s.personal, uuid.Nil); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id FROM users WHERE tenant_id = $1 AND role = 'service' ORDER BY id FOR UPDATE`, s.personal)
		if err != nil {
			return err
		}
		services, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return err
		}
		// Its rows go by their foreign keys, a deleted number's under the
		// trigger that must see the number.
		if err := withQuarantine(ctx, tx, func() error {
			tag, err := tx.Exec(ctx, `DELETE FROM tenants WHERE id = $1 AND kind = 'personal' AND personal_owner_id = $2`, s.personal, s.user)
			return oneRow(tag.RowsAffected(), err, "the personal workspace")
		}); err != nil {
			return err
		}
		for _, id := range services {
			if err := forgetServiceTx(ctx, tx, s.personal, id); err != nil {
				return err
			}
		}
	}
	if s.Workspace == nil {
		return nil
	}
	for _, table := range contractRows {
		if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE workspace_id = $1`, *s.Workspace); err != nil {
			return err
		}
	}
	return nil
}

// forgetServiceTx deletes a service account of the workspace just deleted,
// unless another workspace has it too.
func forgetServiceTx(ctx context.Context, tx pgx.Tx, home, id uuid.UUID) error {
	if err := scope(ctx, tx, uuid.Nil, id); err != nil {
		return err
	}
	var elsewhere bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM workspace_memberships WHERE user_id = $1)`, id).Scan(&elsewhere); err != nil || elsewhere {
		return err
	}
	if err := scope(ctx, tx, home, uuid.Nil); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM users WHERE id = $1 AND tenant_id = $2 AND role = 'service'`, id, home)
	return oneRow(tag.RowsAffected(), err, "a service account")
}

// forgetAddressTx deletes what names the person by their sub or their
// address and by no foreign key: sign-ins under way, addresses verified and
// invitations that are over. A live invitation to the address is another
// person's act and expires by itself.
func (s closingStep) forgetAddressTx(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `DELETE FROM platform_login_tickets WHERE sub = $1 OR user_id = $2`, s.Sub, s.user); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT a FROM (SELECT $2::text UNION SELECT email FROM platform_identities WHERE sub = $1) q(a)
		WHERE NOT EXISTS (SELECT 1 FROM user_logins l WHERE l.email = a AND l.user_id <> $3)`, s.Sub, s.email, s.user)
	if err != nil {
		return err
	}
	addresses, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM email_signup_verifications WHERE email = ANY ($1)`, addresses); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM invites WHERE lower(email) = ANY ($1)
		AND (completed_at IS NOT NULL OR revoked_at IS NOT NULL OR expires_at <= clock_timestamp())`, addresses); err != nil {
		return err
	}
	return s.forgetRetirementsTx(ctx, tx, addresses)
}

// forgetRetirementsTx takes the person out of the reports of the keys'
// retirements: a key they made says so no more, and the rows of their
// personal workspace go. The counts stay.
func (s closingStep) forgetRetirementsTx(ctx context.Context, tx pgx.Tx, addresses []string) error {
	_, err := tx.Exec(ctx, `UPDATE key_retirements r SET report = n.report
		FROM (SELECT applied_at, report
			|| CASE WHEN report ? 'keys' THEN jsonb_build_object('keys', coalesce((SELECT jsonb_agg(
					CASE WHEN e->>'creator' = $1::uuid::text OR lower(e->>'creator') = ANY ($2) THEN e || '{"creator": ""}' ELSE e END ORDER BY i)
				FROM jsonb_array_elements(report->'keys') WITH ORDINALITY k(e, i) WHERE e->>'workspace' <> $3::uuid::text), '[]')) ELSE '{}' END
			|| CASE WHEN report ? 'kept' THEN jsonb_build_object('kept', coalesce((SELECT jsonb_agg(e ORDER BY i)
				FROM jsonb_array_elements(report->'kept') WITH ORDINALITY k(e, i) WHERE e->>'workspace' <> $3::uuid::text), '[]')) ELSE '{}' END AS report
			FROM key_retirements) n
		WHERE n.applied_at = r.applied_at AND n.report <> r.report`, s.Sub, addresses, s.personal)
	return err
}

// forgetPersonTx deletes the person and closes the closing.
func (s closingStep) forgetPersonTx(ctx context.Context, tx pgx.Tx) error {
	if err := s.forgetAddressTx(ctx, tx); err != nil {
		return err
	}
	if err := scope(ctx, tx, s.home, uuid.Nil); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM users WHERE id = $1 AND tenant_id = $2 AND role <> 'service' AND status = 'disabled'`, s.user, s.home)
	if err := oneRow(tag.RowsAffected(), err, "the person"); err != nil {
		return err
	}
	tag, err = tx.Exec(ctx, `UPDATE contract_closings SET forgotten_at = clock_timestamp(), user_id = NULL, personal_workspace = NULL
		WHERE sub = $1 AND forgotten_at IS NULL AND canceled_at IS NULL`, s.Sub)
	return oneRow(tag.RowsAffected(), err, "the forgotten closing")
}

// scrubTx empties the account of a person an open hold elsewhere still
// needs: its id, public key, platform link and platform key stay.
func (s closingStep) scrubTx(ctx context.Context, tx pgx.Tx) error {
	if err := s.forgetAddressTx(ctx, tx); err != nil {
		return err
	}
	// The sessions name the passkeys.
	if err := scope(ctx, tx, uuid.Nil, s.user); err != nil {
		return err
	}
	for _, table := range []string{"sessions", "user_passkeys", "passkey_challenges", "contract_person_notices"} {
		if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE user_id = $1`, s.user); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM invites WHERE created_by = $1 OR claimed_by = $1`, s.user); err != nil {
		return err
	}
	if err := scope(ctx, tx, s.home, uuid.Nil); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE users SET name = '', avatar = '', locale = NULL, email = $3 WHERE id = $1 AND tenant_id = $2`,
		s.user, s.home, closedAddress(s.user))
	if err := oneRow(tag.RowsAffected(), err, "the person"); err != nil {
		return err
	}
	// An older account's password and recovery code go too: the platform's
	// wrap opens the same key.
	if _, err := tx.Exec(ctx, `UPDATE users SET auth_hash = NULL, kdf_salt = NULL, kdf_params = NULL, wrapped_usk = NULL, recovery_wrap = NULL,
			recovery_hash = NULL
		WHERE id = $1 AND auth_source = 'platform' AND EXISTS (SELECT 1 FROM platform_wraps WHERE user_id = $1)`, s.user); err != nil {
		return err
	}
	tag, err = tx.Exec(ctx, `UPDATE platform_identities SET email = $2, email_changed_at = NULL WHERE sub = $1`, s.Sub, closedAddress(s.user))
	return oneRow(tag.RowsAffected(), err, "the person's platform link")
}

// FinishClosings marks as unsubscribed each forgotten closing whose sub has
// no subscription any more: the sweep of an older release, or a restored
// copy, left it unmarked (ForgetIntent marks it now).
func (c *Contract) FinishClosings(ctx context.Context) (int64, error) {
	tag, err := c.pool.Exec(ctx, `UPDATE contract_closings cl SET unsubscribed_at = clock_timestamp()
		WHERE cl.forgotten_at IS NOT NULL AND cl.unsubscribed_at IS NULL
		  AND NOT EXISTS (SELECT 1 FROM contract_accounts a WHERE a.sub = cl.sub)`)
	return tag.RowsAffected(), err
}
