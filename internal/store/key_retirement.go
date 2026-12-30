package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The retirement of Wappie's own API keys on a platform installation
// (whatserverd tokens retire-keys; step 7's plan, 7.1 and 7.2): once the
// platform's tokens are on, every live key is revoked but for those a live
// assistant or a live number could need, each kept with its reason
// (keepKey; the platform's rule of 2026-12-30). A standing service account such a key acted as, or a
// revoked old local MCP token did, is removed where every number it holds
// a key of keeps a human holder.

// RevokeReasonPlatformTokens is api_keys.revoke_reason for a key the
// retirement revoked.
const RevokeReasonPlatformTokens = "platform_tokens"

// The classes of 0061's api_key_class (the plan's 7.1), by shape first and
// then by creator. Which are retired, keepKey says.
const (
	KeyClassMCP       = "mcp"
	KeyClassMCPSetup  = "mcp_setup"
	KeyClassLegacyMCP = "legacy_mcp"
	KeyClassCLI       = "cli"
	KeyClassREST      = "rest"
)

// Why a key stays out of the retirement (RetireKey.Keep). A revoked key
// never comes back, and a kept one is seen in the list and revoked by hand,
// so a doubt keeps.
const (
	// KeepConnection: an MCP connection names it.
	KeepConnection = "connection"
	// KeepSetup: in the shape of an MCP setup's key, which ends by itself
	// within 31 minutes.
	KeepSetup = "setup"
	// KeepLocalAssistant: in the shape of an old local MCP token, whatever
	// issued it: until tokens are on, the panel still issues one.
	KeepLocalAssistant = "local_assistant"
	// KeepAssistantName: named as an assistant's key (LegacyTokenPrefix), or
	// acting as an assistant's account (mcp-…).
	KeepAssistantName = "assistant_name"
	// KeepLastReader: it acts as an account that holds a number's key and
	// no person does: without it nothing reads the number.
	KeepLastReader = "last_reader"
	// KeepReadInUse: a read key used within RetireUnused. A local MCP
	// server runs on a read key of any name (packages/mcp/README.md), and
	// nothing here tells it from another program's.
	KeepReadInUse = "read_in_use"
)

// RetireUnused is how long a read key must be unused to be retired.
const RetireUnused = 30 * 24 * time.Hour

// assistantAccountPrefix starts the name of an account made for an
// assistant (api_key_class reads the same mark).
const assistantAccountPrefix = "mcp-"

// Why a standing service account is kept (KeptService.Reason).
const (
	// KeptNoRetiredKey: no retired key ever acted as it, nor a revoked old
	// local MCP token, and no earlier retirement kept it. It is not the
	// retirement's.
	KeptNoRetiredKey = "no_retired_key"
	// KeptSparedKey: a key the retirement spares acts as it.
	KeptSparedKey = "spared_key"
	// KeptSoleReader: a number it holds a key of has no other human
	// holder at that epoch (humanStrandedTx). A later run
	// removes it once one exists.
	KeptSoleReader = "sole_reader"
	// KeptForItsKeys: a person's recovery stopped it, and it stays only for
	// the keys it holds (contract_kept_services). A row that says a person
	// has them again proves nothing, so no run removes it: an operator ends
	// it (Contract.EndKeptService).
	KeptForItsKeys = "kept_for_its_keys"
)

// ErrRetireNeedsTokens refuses the retirement unless the contract is on
// and the token mode is on: before then the platform's tokens replace
// nothing.
var ErrRetireNeedsTokens = errors.New("store: retire-keys needs the contract on and tokens on")

// ErrRetireConfirm is an apply whose -confirm is not the count of keys it
// would revoke now: nothing is written.
type ErrRetireConfirm struct{ Confirm, Revoke int }

func (e *ErrRetireConfirm) Error() string {
	return fmt.Sprintf("store: -confirm %d, but %d keys would be revoked now; run the dry run again", e.Confirm, e.Revoke)
}

// RetireKey is one live key of the retirement.
type RetireKey struct {
	Workspace uuid.UUID
	ID        uuid.UUID
	Prefix    string
	Name      string
	Scope     KeyScope
	// Class is api_key_class's; Origin is how the key was issued ("" for
	// none); Retire is whether it is revoked, Keep the reason when not.
	Class, Origin string
	Retire        bool
	Keep          string
	// AllNumbers is a key with no list of numbers; Numbers is its list, by
	// the names the console shows.
	AllNumbers bool
	Numbers    []string
	// CreatorName is the creator as a person knows them: their name and
	// address, else the address, "" for the command line's. It is for the
	// list alone and is never stored.
	CreatorName string
	// Creator is the creator's platform sub, else the address, else ""
	// (the command line's).
	Creator string
	// ActsAs is the service account's name, "" for none.
	ActsAs     string
	ActsAsID   *uuid.UUID
	LastUsedAt *time.Time
}

// RetireService is one standing service account: a service membership
// with no deadline, that no connection names and that is no token
// identity. Remove, or kept for Reason.
type RetireService struct {
	Workspace uuid.UUID
	UserID    uuid.UUID
	Name      string
	Remove    bool
	Reason    string
	// SoleReaderOf names the numbers whose key no person holds, for
	// KeptSoleReader.
	SoleReaderOf []string
}

// RetireWorkspace is one workspace's part.
type RetireWorkspace struct {
	ID       uuid.UUID
	Name     string
	Keys     []RetireKey
	Services []RetireService
}

// KeyRetirement is what a dry run would do, or what an apply did.
type KeyRetirement struct {
	// AppliedAt is the apply's time (the revoked keys' revoked_at and the
	// key_retirements row's), zero for a dry run.
	AppliedAt  time.Time
	Workspaces []RetireWorkspace
	// Revoke counts the keys revoked; Removed the services removed; Kept
	// the services a retired key acted as that were kept (a later run may
	// remove them).
	Revoke, Removed, Kept int
}

// retireReport is key_retirements.report: each key revoked, which goes
// 13 months after the apply (RetainAPIKeys), and each service a retired
// key acted as that was kept, which stays, so a later run still finds it
// once those keys are deleted.
type retireReport struct {
	Keys []retireReportKey  `json:"keys"`
	Kept []retireReportKept `json:"kept"`
}

type retireReportKey struct {
	Workspace uuid.UUID `json:"workspace"`
	Prefix    string    `json:"prefix"`
	Name      string    `json:"name"`
	Class     string    `json:"class"`
	Creator   string    `json:"creator"`
	ActsAs    string    `json:"acts_as,omitempty"`
}

type retireReportKept struct {
	Workspace uuid.UUID `json:"workspace"`
	UserID    uuid.UUID `json:"user_id"`
	Reason    string    `json:"reason"`
}

// RetirePlan is the dry run: what Retire would do now, in one read-only
// transaction. It writes nothing.
func (a *APIKeys) RetirePlan(ctx context.Context) (KeyRetirement, error) {
	var out KeyRetirement
	err := pgx.BeginTxFunc(ctx, a.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		out, err = retireTx(ctx, tx, false, 0, "")
		return err
	})
	return out, err
}

// Retire is the apply, in one transaction over every workspace. It holds
// the modes it checks first: contract_state, then contract_token_state,
// FOR SHARE (DB25 steps 1 and 2), so neither mode turns off under it. Then
// each workspace's row (lockWorkspaceAccess, DB25 step 3), in workspace id
// order, held to the commit. That blocks every insert with a foreign key
// to the workspace (a message's capture, say) until then, for the run's
// fraction of a second.
//
// In each workspace it revokes every live key keepKey does not keep
// (revoked_at the apply's time, revoke_reason platform_tokens). Then it
// removes each standing service account that no spared live key acts as,
// that a key revoked by this or an earlier retirement acted as (or an
// earlier report kept, or a revoked old local MCP token acted as), and
// where every number it holds a key of keeps a human holder
// (humanStrandedTx), with a workspace_member_history row.
// Then it writes the key_retirements row, with the apply's time. One
// transaction checks confirm against the count once, and writes one row
// per apply.
//
// confirm must equal the count of keys to revoke, or nothing is written
// (ErrRetireConfirm). by is who ran it. Run again, it revokes nothing, and
// removes a service kept before that now has a human holder.
//
// The revoked keys' sockets live in the server processes: each closes
// within ConnectionKey's one-second check there.
func (a *APIKeys) Retire(ctx context.Context, confirm int, by string) (KeyRetirement, error) {
	var out KeyRetirement
	err := retryDeadlock(ctx, func() error {
		return pgx.BeginTxFunc(ctx, a.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			var err error
			out, err = retireTx(ctx, tx, true, confirm, by)
			return err
		})
	})
	return out, err
}

func retireTx(ctx context.Context, tx pgx.Tx, apply bool, confirm int, by string) (KeyRetirement, error) {
	var out KeyRetirement
	// The apply holds both modes until it commits, in DB25's order; the
	// dry run, read only, takes no lock.
	lock := ""
	if apply {
		lock = " FOR SHARE"
	}
	var contract, tokens string
	if err := tx.QueryRow(ctx, `SELECT mode FROM contract_state`+lock).Scan(&contract); err != nil {
		return out, err
	}
	if err := tx.QueryRow(ctx, `SELECT mode FROM contract_token_state`+lock).Scan(&tokens); err != nil {
		return out, err
	}
	if contract == ContractOff || tokens != TokensOn {
		return out, ErrRetireNeedsTokens
	}
	if apply {
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&out.AppliedAt); err != nil {
			return out, err
		}
	}
	rows, err := tx.Query(ctx, `SELECT id, name FROM tenants ORDER BY id`)
	if err != nil {
		return out, err
	}
	workspaces, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (RetireWorkspace, error) {
		var w RetireWorkspace
		err := r.Scan(&w.ID, &w.Name)
		return w, err
	})
	if err != nil {
		return out, err
	}
	var report retireReport
	for _, w := range workspaces {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, w.ID.String()); err != nil {
			return out, err
		}
		if apply {
			if err := lockWorkspaceAccess(ctx, tx, w.ID); err != nil {
				return out, err
			}
		}
		if err := retireWorkspaceTx(ctx, tx, &w, apply, out.AppliedAt); err != nil {
			return out, err
		}
		for _, k := range w.Keys {
			if k.Retire {
				out.Revoke++
				report.Keys = append(report.Keys, retireReportKey{Workspace: w.ID, Prefix: k.Prefix, Name: k.Name, Class: k.Class,
					Creator: k.Creator, ActsAs: k.ActsAs})
			}
		}
		for _, s := range w.Services {
			switch {
			case s.Remove:
				out.Removed++
			case s.Reason != KeptNoRetiredKey:
				out.Kept++
				report.Kept = append(report.Kept, retireReportKept{Workspace: w.ID, UserID: s.UserID, Reason: s.Reason})
			}
		}
		out.Workspaces = append(out.Workspaces, w)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', '', true)`); err != nil {
		return out, err
	}
	if !apply {
		return out, nil
	}
	if out.Revoke != confirm {
		return out, &ErrRetireConfirm{Confirm: confirm, Revoke: out.Revoke}
	}
	if report.Keys == nil {
		report.Keys = []retireReportKey{}
	}
	if report.Kept == nil {
		report.Kept = []retireReportKept{}
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return out, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO key_retirements (applied_at, revoked, services_removed, services_kept, report, by)
		VALUES ($1, $2, $3, $4, $5, $6)`, out.AppliedAt, out.Revoke, out.Removed, out.Kept, raw, by)
	return out, err
}

// keepKey is why a live key stays out of the retirement, "" for one it
// revokes. inUse is whether it was used within RetireUnused; lastReader,
// whether the account it acts as holds a number's key that no person holds.
// Its origin never counts: a key issued as rest in an assistant's shape may
// be an assistant's all the same.
func keepKey(k RetireKey, inUse, lastReader bool) string {
	switch {
	case k.Class == KeyClassMCP:
		return KeepConnection
	case k.Class == KeyClassMCPSetup:
		return KeepSetup
	case k.Class == KeyClassLegacyMCP:
		return KeepLocalAssistant
	case strings.HasPrefix(k.Name, LegacyTokenPrefix), strings.HasPrefix(k.ActsAs, assistantAccountPrefix):
		return KeepAssistantName
	case lastReader:
		return KeepLastReader
	case inUse && k.Scope == ScopeRead:
		return KeepReadInUse
	}
	return ""
}

// numberNamesTx names every number of the workspace as the console does, for
// the owner's list: its label, else its place; never its number, nor the
// name WhatsApp gives it (itemLabel).
func numberNamesTx(ctx context.Context, tx pgx.Tx, tenant uuid.UUID) (map[uuid.UUID]string, error) {
	rows, err := tx.Query(ctx, `SELECT id, coalesce(label, ''), coalesce(pn, ''), coalesce(ordinal, 0), deleted_at IS NOT NULL
		FROM devices WHERE tenant_id = $1`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]string{}
	for rows.Next() {
		var id uuid.UUID
		var name, pn string
		var ordinal int
		var deleted bool
		if err := rows.Scan(&id, &name, &pn, &ordinal, &deleted); err != nil {
			return nil, err
		}
		shown := fmt.Sprintf("number %d, with no name", ordinal)
		if lbl, _ := itemLabel(id, name, pn); lbl != nil {
			shown = *lbl
		}
		if deleted {
			shown += " (deleted, can be recovered)"
		}
		out[id] = shown
	}
	return out, rows.Err()
}

// namesOf are the names of ids, sorted.
func namesOf(names map[uuid.UUID]string, ids []uuid.UUID) []string {
	var out []string
	for _, id := range ids {
		if n, ok := names[id]; ok {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// retireWorkspaceTx is one workspace's part, under its app.tenant_id (and,
// for an apply, its row lock): its live keys, classified, revoked when
// applying; then its standing service accounts, judged, removed when
// applying.
func retireWorkspaceTx(ctx context.Context, tx pgx.Tx, w *RetireWorkspace, apply bool, at time.Time) error {
	lock := ""
	if apply {
		lock = " FOR UPDATE OF k"
	}
	numbers, err := numberNamesTx(ctx, tx, w.ID)
	if err != nil {
		return err
	}
	// The creator's sub (platform_identities has no policy), else the
	// address, a removed member's from the history.
	rows, err := tx.Query(ctx, `SELECT k.id, k.prefix, k.name, k.scope, api_key_class(k), coalesce(k.origin, ''), k.last_used_at, k.acts_as,
			coalesce(pi.sub::text, u.email, creator.email, ''), coalesce(s.email, service.email, ''),
			coalesce(nullif(u.name, '') || ' <' || u.email || '>', u.email, creator.email, ''),
			NOT k.devices_restricted, ARRAY(SELECT x.device_id FROM api_key_devices x WHERE x.api_key_id = k.id),
			coalesce(k.last_used_at > now() - make_interval(secs => $2), false)
		FROM api_keys k
		LEFT JOIN users u ON u.id = k.created_by
		LEFT JOIN platform_identities pi ON pi.user_id = k.created_by
		LEFT JOIN workspace_member_history creator ON creator.tenant_id = k.tenant_id AND creator.user_id = k.created_by
		LEFT JOIN users s ON s.id = k.acts_as
		LEFT JOIN workspace_member_history service ON service.tenant_id = k.tenant_id AND service.user_id = k.acts_as
		WHERE k.tenant_id = $1 AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > now())
		ORDER BY k.created_at, k.id`+lock, w.ID, RetireUnused.Seconds())
	if err != nil {
		return err
	}
	inUse := map[uuid.UUID]bool{}
	w.Keys, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (RetireKey, error) {
		k := RetireKey{Workspace: w.ID}
		var actsAs string
		var devices []uuid.UUID
		var used bool
		if err := r.Scan(&k.ID, &k.Prefix, &k.Name, &k.Scope, &k.Class, &k.Origin, &k.LastUsedAt, &k.ActsAsID, &k.Creator, &actsAs,
			&k.CreatorName, &k.AllNumbers, &devices, &used); err != nil {
			return k, err
		}
		inUse[k.ID] = used
		if !k.AllNumbers {
			k.Numbers = namesOf(numbers, devices)
		}
		if actsAs != "" {
			k.ActsAs = ServiceName(User{Role: RoleService, Email: actsAs})
		}
		return k, nil
	})
	if err != nil {
		return err
	}
	// The numbers whose key an account holds and no person does.
	stranded := map[uuid.UUID][]uuid.UUID{}
	strandedBy := func(account uuid.UUID) ([]uuid.UUID, error) {
		if held, ok := stranded[account]; ok {
			return held, nil
		}
		held, err := humanStrandedTx(ctx, tx, w.ID, account, nil)
		if err != nil {
			return nil, err
		}
		stranded[account] = held
		return held, nil
	}
	var retired []uuid.UUID
	for i := range w.Keys {
		k := &w.Keys[i]
		var last []uuid.UUID
		if k.ActsAsID != nil {
			if last, err = strandedBy(*k.ActsAsID); err != nil {
				return err
			}
		}
		if k.Keep = keepKey(*k, inUse[k.ID], len(last) > 0); k.Keep == "" {
			k.Retire = true
			retired = append(retired, k.ID)
		}
	}
	if apply && len(retired) > 0 {
		tag, err := tx.Exec(ctx, `UPDATE api_keys SET revoked_at = $2, revoke_reason = 'platform_tokens'
			WHERE id = ANY ($1) AND revoked_at IS NULL`, retired, at)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != int64(len(retired)) {
			return fmt.Errorf("store: retire-keys revoked %d of %d keys it locked", tag.RowsAffected(), len(retired))
		}
	}

	// A candidate: a key the retirement revoked acted as it, or an earlier
	// report kept it, or a revoked old local MCP token acted as it (12b's
	// M2L revokes one and keeps its account while a number has no other
	// human holder; a later run removes the account once one does).
	rows, err = tx.Query(ctx, `SELECT m.user_id, u.email,
			EXISTS (SELECT 1 FROM api_keys k WHERE k.tenant_id = m.tenant_id AND k.acts_as = m.user_id AND k.revoke_reason = 'platform_tokens')
			OR EXISTS (SELECT 1 FROM key_retirements r, jsonb_array_elements(r.report->'kept') e
				WHERE e->>'workspace' = m.tenant_id::text AND e->>'user_id' = m.user_id::text)
			OR EXISTS (SELECT 1 FROM api_keys k WHERE k.tenant_id = m.tenant_id AND k.acts_as = m.user_id
				AND k.origin = 'legacy_mcp' AND k.revoked_at IS NOT NULL),
			EXISTS (SELECT 1 FROM contract_kept_services s WHERE s.tenant_id = m.tenant_id AND s.user_id = m.user_id)
		FROM workspace_memberships m JOIN users u ON u.id = m.user_id
		WHERE m.tenant_id = $1 AND m.role = 'service' AND m.expires_at IS NULL AND NOT u.token_identity
		  AND NOT EXISTS (SELECT 1 FROM mcp_connections c WHERE c.service_user_id = m.user_id)
		ORDER BY m.user_id`, w.ID)
	if err != nil {
		return err
	}
	type standing struct {
		RetireService
		email string
		acted bool
		kept  bool
	}
	services, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (standing, error) {
		s := standing{RetireService: RetireService{Workspace: w.ID}}
		err := r.Scan(&s.UserID, &s.email, &s.acted, &s.kept)
		s.Name = ServiceName(User{Role: RoleService, Email: s.email})
		return s, err
	})
	if err != nil {
		return err
	}
	for _, s := range services {
		spared := false
		for _, k := range w.Keys {
			if k.ActsAsID != nil && *k.ActsAsID == s.UserID {
				// A dry run's keys to retire act as it from this run. One kept
				// for its number's sake waits as its account does: both go in
				// a run after a person has the number's key.
				s.acted = s.acted || k.Retire || k.Keep == KeepLastReader
				spared = spared || (!k.Retire && k.Keep != KeepLastReader)
			}
		}
		switch {
		case !s.acted:
			s.Reason = KeptNoRetiredKey
		case spared:
			s.Reason = KeptSparedKey
		case s.kept:
			s.Reason = KeptForItsKeys
		default:
			held, err := strandedBy(s.UserID)
			if err != nil {
				return err
			}
			s.Remove = len(held) == 0
			if !s.Remove {
				s.Reason, s.SoleReaderOf = KeptSoleReader, namesOf(numbers, held)
			}
		}
		if s.Remove && apply {
			if err := removeServiceAccountTx(ctx, tx, w.ID, s.UserID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO workspace_member_history (tenant_id, user_id, email) VALUES ($1, $2, $3)
				ON CONFLICT (tenant_id, user_id) DO UPDATE SET email = excluded.email, removed_at = now()`, w.ID, s.UserID, s.email); err != nil {
				return err
			}
		}
		w.Services = append(w.Services, s.RetireService)
	}
	return nil
}
