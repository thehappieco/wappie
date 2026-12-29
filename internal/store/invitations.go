package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"whatserver2/internal/pg"
)

var ErrInviteNotRecoverable = errors.New("store: the original invitation code is not recoverable; generate a new code")

// ErrInvitationsPaused refuses a person invitation into a team the
// platform's documents name (decision 0040; the plan's DB6): its people
// join through The Happie Co, and until Wappie applies the platform's
// members (enforce) person invitations are neither issued nor redeemed
// there. Service invitations stay open.
var ErrInvitationsPaused = errors.New("store: person invitations into this team are paused: its people join through The Happie Co")

// ErrManagedElsewhere refuses an act that is made in the platform's console
// instead, before anything changes: a person invitation by a platform
// account in the hosted build, in every mode (DS53; the caller decides who
// that is), and, with the contract at enforce, any person invitation, any
// new workspace (peopleManagedTx) and any change of a recorded workspace's
// people or profile (managedTx).
var ErrManagedElsewhere = errors.New("store: the platform's console manages this workspace's name, people and invitations")

// managedFrom and managedTo hold managedTx's expression, around the
// workspace's id.
const (
	managedFrom = `SELECT s.mode = 'enforce' AND EXISTS (SELECT 1 FROM contract_workspaces w WHERE w.workspace_id = `
	managedTo   = `) FROM contract_state s`
	managedSQL  = managedFrom + `$1` + managedTo
)

// managedTx reports whether the platform decides tenant's members, roles
// and name now: the contract at enforce and the workspace recorded. The
// caller holds tenant's row lock, or accepts an answer that may be a moment
// old. It locks nothing itself: under the row's lock an act either reads
// enforce and is refused, or commits before the switch's first pass, which
// needs the same lock and repairs it.
func managedTx(ctx context.Context, tx pgx.Tx, tenant uuid.UUID) (bool, error) {
	var managed bool
	err := tx.QueryRow(ctx, managedSQL, tenant).Scan(&managed)
	return managed, err
}

// MembersManaged reads managedTx without a lock.
func (u *Users) MembersManaged(ctx context.Context, tenant uuid.UUID) (bool, error) {
	var managed bool
	err := u.pool.QueryRow(ctx, managedSQL, tenant).Scan(&managed)
	return managed, err
}

// peopleManagedTx reports whether new people and new workspaces come from
// the platform only: the contract at enforce, whatever the workspace.
func peopleManagedTx(ctx context.Context, tx pgx.Tx) (bool, error) {
	var managed bool
	err := tx.QueryRow(ctx, `SELECT mode = 'enforce' FROM contract_state`).Scan(&managed)
	return managed, err
}

// invitationsPausedTx is the one predicate that closes person invitations.
// At enforce every one is ErrManagedElsewhere. Below it, one into a team
// recorded as a platform workspace is ErrInvitationsPaused: the record is
// the key, in every mode and with or without a transport, so neither a
// configuration nor a return to observe or off reopens these invitations;
// only the 0051 down-step, which drops the record, does.
func invitationsPausedTx(ctx context.Context, tx pgx.Tx, tenant uuid.UUID, role string) error {
	if role == RoleService {
		return nil
	}
	managed, err := peopleManagedTx(ctx, tx)
	if err != nil {
		return err
	}
	if managed {
		return ErrManagedElsewhere
	}
	var paused bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM contract_workspaces WHERE workspace_id = $1 AND kind = 'team')`,
		tenant).Scan(&paused); err != nil {
		return err
	}
	if paused {
		return ErrInvitationsPaused
	}
	return nil
}

// standingServicePausedTx refuses a standing service account's invitation
// (role service, not provisional) while keys are narrowed (KeysNarrowed),
// issued or redeemed, with ErrTokensAreThePlatforms: such an account is
// what a general key acts as, and the platform's tokens replace those
// (the plan's 7.3). A provisional one, a content consent's, is not.
func standingServicePausedTx(ctx context.Context, tx pgx.Tx, role string, provisional bool) error {
	if role != RoleService || provisional {
		return nil
	}
	narrowed, err := keysNarrowedTx(ctx, tx)
	if err != nil {
		return err
	}
	if narrowed {
		return ErrTokensAreThePlatforms
	}
	return nil
}

type Invitation struct {
	ID          uuid.UUID  `json:"id"`
	Email       string     `json:"email"`
	Role        string     `json:"role"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	CompletedAt *time.Time `json:"completed_at"`
	RevokedAt   *time.Time `json:"revoked_at"`
	CanReveal   bool       `json:"can_reveal"`
}

func (u *Users) SetInviteEncryptionKey(key []byte) error {
	if len(key) != 0 && len(key) != 32 {
		return errors.New("invite encryption key must be 32 bytes")
	}
	u.inviteEncryptionKey = append([]byte(nil), key...)
	return nil
}
func (u *Users) inviteCipher() (cipher.AEAD, error) {
	if len(u.inviteEncryptionKey) == 0 {
		return nil, ErrInviteNotRecoverable
	}
	block, err := aes.NewCipher(u.inviteEncryptionKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
func inviteAAD(tenant, id uuid.UUID) []byte {
	return []byte("wappie/invite/v1/" + tenant.String() + "/" + id.String())
}
func (u *Users) sealInvite(tenant, id uuid.UUID, secret string) ([]byte, error) {
	if len(u.inviteEncryptionKey) == 0 {
		return nil, nil
	}
	aead, err := u.inviteCipher()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, []byte(secret), inviteAAD(tenant, id)), nil
}
func (u *Users) createInviteTx(ctx context.Context, tx pgx.Tx, tenant uuid.UUID, role, email string, creator *uuid.UUID, ttl time.Duration) (string, Invitation, error) {
	return u.createInviteKindTx(ctx, tx, tenant, role, email, creator, ttl, false)
}

// createInviteKindTx is createInviteTx for either kind of invitation;
// provisional is the thirty-minute service invitation of a content consent.
// It is the one writer of invites, so a person invitation into a recorded
// team, or at enforce, and a standing service account's while keys are
// narrowed, are refused here for every route: a member's, a regenerated one
// and the operator's whatserverd invite.
func (u *Users) createInviteKindTx(ctx context.Context, tx pgx.Tx, tenant uuid.UUID, role, email string, creator *uuid.UUID, ttl time.Duration, provisional bool) (string, Invitation, error) {
	if err := invitationsPausedTx(ctx, tx, tenant, role); err != nil {
		return "", Invitation{}, err
	}
	if err := standingServicePausedTx(ctx, tx, role, provisional); err != nil {
		return "", Invitation{}, err
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", Invitation{}, err
	}
	secret := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256(raw)
	out := Invitation{ID: uuid.New(), Email: normaliseEmail(email), Role: role, Status: "pending", ExpiresAt: time.Now().Add(ttl), CanReveal: len(u.inviteEncryptionKey) == 32}
	sealed, err := u.sealInvite(tenant, out.ID, secret)
	if err != nil {
		return "", out, err
	}
	var address *string
	if email != "" {
		address = &out.Email
	}
	err = tx.QueryRow(ctx, `INSERT INTO invites(id,invite_id,tenant_id,role,email,created_by,expires_at,secret_ciphertext,provisional) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING created_at`, out.ID, sum[:], tenant, role, address, creator, out.ExpiresAt, sealed, provisional).Scan(&out.CreatedAt)
	return secret, out, err
}
func (u *Users) managerInvite(ctx context.Context, tx pgx.Tx, tenant, actor, id uuid.UUID) (Invitation, []byte, error) {
	actorRole, err := lockWorkspaceManager(ctx, tx, tenant, actor)
	if err != nil {
		return Invitation{}, nil, err
	}
	var out Invitation
	var sealed []byte
	err = tx.QueryRow(ctx, `SELECT id,coalesce(email,''),role,created_at,expires_at,completed_at,revoked_at,secret_ciphertext FROM invites WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tenant, id).Scan(&out.ID, &out.Email, &out.Role, &out.CreatedAt, &out.ExpiresAt, &out.CompletedAt, &out.RevokedAt, &sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	if err != nil {
		return out, nil, err
	}
	if actorRole != "owner" && (out.Role == "owner" || out.Role == "admin") {
		return out, nil, ErrMembershipForbidden
	}
	out.finish(len(sealed) > 0 && len(u.inviteEncryptionKey) == 32)
	return out, sealed, nil
}
func (i *Invitation) finish(reveal bool) {
	i.Status = "pending"
	if i.CompletedAt != nil {
		i.Status = "accepted"
	} else if i.RevokedAt != nil {
		i.Status = "revoked"
	} else if !i.ExpiresAt.After(time.Now()) {
		i.Status = "expired"
	}
	i.CanReveal = reveal && i.Status == "pending"
}
func (u *Users) Invitations(ctx context.Context, tenant, actor uuid.UUID) ([]Invitation, error) {
	out := []Invitation{}
	err := pg.InTenantTx(ctx, u.pool, tenant.String(), func(tx pgx.Tx) error {
		role, e := lockWorkspaceManager(ctx, tx, tenant, actor)
		if e != nil {
			return e
		}
		rows, e := tx.Query(ctx, `SELECT id,coalesce(email,''),role,created_at,expires_at,completed_at,revoked_at,secret_ciphertext IS NOT NULL FROM invites WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 500`, tenant)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var item Invitation
			var hasCipher bool
			if e = rows.Scan(&item.ID, &item.Email, &item.Role, &item.CreatedAt, &item.ExpiresAt, &item.CompletedAt, &item.RevokedAt, &hasCipher); e != nil {
				return e
			}
			item.finish(hasCipher && len(u.inviteEncryptionKey) == 32 && (role == "owner" || (item.Role != "owner" && item.Role != "admin")))
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}

// RevealInvitation answers a pending invitation's code. A person's is
// refused at enforce (ErrManagedElsewhere): it opens nothing.
func (u *Users) RevealInvitation(ctx context.Context, tenant, actor, id uuid.UUID) (string, error) {
	var secret string
	err := pg.InTenantTx(ctx, u.pool, tenant.String(), func(tx pgx.Tx) error {
		inv, sealed, e := u.managerInvite(ctx, tx, tenant, actor, id)
		if e != nil {
			return e
		}
		if inv.Role != RoleService {
			managed, e := peopleManagedTx(ctx, tx)
			if e != nil {
				return e
			}
			if managed {
				return ErrManagedElsewhere
			}
		}
		if inv.Status != "pending" {
			return ErrInviteInvalid
		}
		if !inv.CanReveal {
			return ErrInviteNotRecoverable
		}
		aead, e := u.inviteCipher()
		if e != nil {
			return e
		}
		if len(sealed) < aead.NonceSize() {
			return ErrInviteNotRecoverable
		}
		raw, e := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], inviteAAD(tenant, id))
		if e != nil {
			return ErrInviteNotRecoverable
		}
		secret = string(raw)
		return nil
	})
	return secret, err
}
func (u *Users) RevokeInvitation(ctx context.Context, tenant, actor, id uuid.UUID) error {
	return pg.InTenantTx(ctx, u.pool, tenant.String(), func(tx pgx.Tx) error {
		inv, _, e := u.managerInvite(ctx, tx, tenant, actor, id)
		if e != nil {
			return e
		}
		if inv.Status == "accepted" {
			return ErrInviteInvalid
		}
		_, e = tx.Exec(ctx, `UPDATE invites SET revoked_at=coalesce(revoked_at,now()),secret_ciphertext=NULL WHERE id=$1 AND tenant_id=$2`, id, tenant)
		return e
	})
}

// RegenerateInvitation revokes a pending or expired invitation's code and
// issues a fresh one of the same role and address. With refusePeople (a
// platform account in the hosted build, DS53) a person's invitation is
// refused with ErrManagedElsewhere before the old code is revoked, so it
// stays as it was; a service's is regenerated. session is the actor's,
// which must still be live (ErrNoSession).
func (u *Users) RegenerateInvitation(ctx context.Context, tenant, actor, session, id uuid.UUID, refusePeople bool) (string, Invitation, error) {
	if session == uuid.Nil {
		return "", Invitation{}, ErrNoSession
	}
	var secret string
	var out Invitation
	err := pg.InTenantTx(ctx, u.pool, tenant.String(), func(tx pgx.Tx) error {
		old, _, e := u.managerInvite(ctx, tx, tenant, actor, id)
		if e != nil {
			return e
		}
		if e = liveSessionTx(ctx, tx, tenant, actor, session); e != nil {
			return e
		}
		if old.Status == "accepted" {
			return ErrInviteInvalid
		}
		if refusePeople && old.Role != RoleService {
			return ErrManagedElsewhere
		}
		// Refused before the old code is revoked: a paused or managed
		// invitation stays as it was (a rollback to release A could still
		// use it).
		if e = canInviteHuman(ctx, tx, tenant, old.Role); e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, `UPDATE invites SET revoked_at=coalesce(revoked_at,now()),secret_ciphertext=NULL WHERE id=$1 AND tenant_id=$2`, id, tenant); e != nil {
			return e
		}
		secret, out, e = u.createInviteTx(ctx, tx, tenant, old.Role, old.Email, &actor, 7*24*time.Hour)
		return e
	})
	return secret, out, err
}

// canInviteHuman refuses a person's invitation where none is issued: while
// they are paused or managed elsewhere, asked first so that nobody is sent
// to make a team that enforce refuses too, and in a personal workspace.
func canInviteHuman(ctx context.Context, tx pgx.Tx, tenant uuid.UUID, role string) error {
	if e := invitationsPausedTx(ctx, tx, tenant, role); e != nil {
		return e
	}
	var kind string
	if e := tx.QueryRow(ctx, `SELECT kind FROM tenants WHERE id=$1`, tenant).Scan(&kind); e != nil {
		return e
	}
	if kind == "personal" && role != RoleService {
		return ErrPersonalWorkspace
	}
	return nil
}
func (u *Users) NewMemberInvitation(ctx context.Context, tenant, actor uuid.UUID, role, email string) (string, Invitation, error) {
	return u.newMemberInvitation(ctx, tenant, actor, uuid.Nil, role, email)
}

// NewMemberInvitationInSession is NewMemberInvitation for the actor's own
// request: the invitation is issued only while session, the one that asked,
// is live (ErrNoSession).
func (u *Users) NewMemberInvitationInSession(ctx context.Context, tenant, actor, session uuid.UUID, role, email string) (string, Invitation, error) {
	if session == uuid.Nil {
		return "", Invitation{}, ErrNoSession
	}
	return u.newMemberInvitation(ctx, tenant, actor, session, role, email)
}

func (u *Users) newMemberInvitation(ctx context.Context, tenant, actor, session uuid.UUID, role, email string) (string, Invitation, error) {
	if role != "owner" && role != "admin" && role != "member" && role != RoleService {
		return "", Invitation{}, ErrInvalidMembership
	}
	if strings.TrimSpace(email) != "" {
		var e error
		email, e = signupEmail(email)
		if e != nil {
			return "", Invitation{}, e
		}
	}
	var secret string
	var inv Invitation
	err := pg.InTenantTx(ctx, u.pool, tenant.String(), func(tx pgx.Tx) error {
		actorRole, e := lockWorkspaceManager(ctx, tx, tenant, actor)
		if e != nil {
			return e
		}
		if e = liveSessionTx(ctx, tx, tenant, actor, session); e != nil {
			return e
		}
		if actorRole != "owner" && (role == "owner" || role == "admin") {
			return ErrMembershipForbidden
		}
		if e = canInviteHuman(ctx, tx, tenant, role); e != nil {
			return e
		}
		secret, inv, e = u.createInviteTx(ctx, tx, tenant, role, email, &actor, 7*24*time.Hour)
		return e
	})
	return secret, inv, err
}

// ServiceInviteIssuer reads who issued a pending standing service
// invitation, and in which workspace, without spending it: the person whose
// freshness registering its account needs (README 7.1, "creating ... a
// service account"). ok is false for any other code: a person invitation,
// a content consent's provisional one, one the operator issued, or one not
// pending; SignupService then answers as it would.
func (u *Users) ServiceInviteIssuer(ctx context.Context, secret string) (tenant, issuer uuid.UUID, ok bool, err error) {
	sum, err := inviteDigest(secret)
	if err != nil {
		return uuid.Nil, uuid.Nil, false, nil //nolint:nilerr // a malformed code is no invitation; SignupService refuses it
	}
	var by *uuid.UUID
	err = u.pool.QueryRow(ctx, `SELECT tenant_id, created_by FROM invites WHERE invite_id = $1 AND role = 'service' AND NOT provisional
		AND completed_at IS NULL AND revoked_at IS NULL AND expires_at > now()`, sum).Scan(&tenant, &by)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && by == nil) {
		return uuid.Nil, uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, uuid.Nil, false, err
	}
	return tenant, *by, true, nil
}

// ProvisionalServiceTTL is how long a content consent's service invitation,
// and then the service account's membership, lasts before the consent binds
// it: long enough to type a password and seal the grants, short enough that
// an abandoned consent leaves nothing behind for long.
const ProvisionalServiceTTL = 30 * time.Minute

// NewProvisionalServiceInvitation issues the service invitation of a content
// consent: role service, valid for ProvisionalServiceTTL, and marked so that
// the account it registers gets a membership with the same deadline.
// ExpireServiceAccounts removes it if no connection takes it in time.
func (u *Users) NewProvisionalServiceInvitation(ctx context.Context, tenant, actor uuid.UUID) (string, Invitation, error) {
	return u.newProvisionalServiceInvitation(ctx, tenant, actor, uuid.Nil)
}

// NewProvisionalServiceInvitationInSession is NewProvisionalServiceInvitation
// for the actor's own request, as NewMemberInvitationInSession is
// NewMemberInvitation's.
func (u *Users) NewProvisionalServiceInvitationInSession(ctx context.Context, tenant, actor, session uuid.UUID) (string, Invitation, error) {
	if session == uuid.Nil {
		return "", Invitation{}, ErrNoSession
	}
	return u.newProvisionalServiceInvitation(ctx, tenant, actor, session)
}

func (u *Users) newProvisionalServiceInvitation(ctx context.Context, tenant, actor, session uuid.UUID) (string, Invitation, error) {
	var secret string
	var inv Invitation
	err := pg.InTenantTx(ctx, u.pool, tenant.String(), func(tx pgx.Tx) error {
		if _, e := lockWorkspaceManager(ctx, tx, tenant, actor); e != nil {
			return e
		}
		if e := liveSessionTx(ctx, tx, tenant, actor, session); e != nil {
			return e
		}
		var e error
		secret, inv, e = u.createInviteKindTx(ctx, tx, tenant, RoleService, "", &actor, ProvisionalServiceTTL, true)
		return e
	})
	return secret, inv, err
}
