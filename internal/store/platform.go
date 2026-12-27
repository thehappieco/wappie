package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/thehappieco/kit/profiles/wappie"

	"whatserver2/internal/obs"
	"whatserver2/internal/pg"
)

// Sign-in through an external identity provider (migration 0048,
// docs/platform-sign-in.md).
//
// The provider's sub names a person; Wappie's users.id names an account. A
// new account created through the provider takes users.id = sub; an
// existing (legacy) account keeps its id, because grants, foreign keys and
// AADs bind it, and is linked to its sub by the browser ceremony. Everything
// is keyed by sub, never by e-mail: an address is at most a hint shown to the
// verified owner of that address.
//
// The account key never reaches this server. What arrives is the 61-byte
// platform wrap (the account key under a key derived from the provider's
// product key, sealed in the browser), checked here for its length and
// header byte only (the kit's wappie.CheckPlatformWrapShape), and the public
// key the account has had since it was created.

const (
	// PlatformAuthSource marks an account that signs in through the provider.
	PlatformAuthSource = "platform"
	// LocalAuthSource is every other account: a password, or a service.
	LocalAuthSource = "local"

	// PlatformTicketTTL is how long a sign-in may take to create or link its
	// account after the provider's answer.
	PlatformTicketTTL = 5 * time.Minute
	// platformTicketAttempts bounds the wrong legacy passwords one ticket may
	// try before it is spent, beside the address and account rate limits.
	platformTicketAttempts = 5

	ticketLen = 32
)

// Ticket kinds: what a sign-in with no session may do next.
const (
	// TicketNew may create an account, or link a legacy one under another
	// address.
	TicketNew = "new"
	// TicketLink may only link a legacy account: one with the provider's
	// address exists, so a second account under it is not offered.
	TicketLink = "link"
	// TicketRewrap stores the wrap of a linked account for a new epoch.
	TicketRewrap = "rewrap"
)

var (
	// ErrTicketInvalid is a ticket that is unknown, used, expired, spent by
	// its failed attempts, or of another kind than the step needs.
	ErrTicketInvalid = errors.New("store: the sign-in ticket is not valid")
	// ErrAlreadyLinked is an account or a sub that already has its link.
	ErrAlreadyLinked = errors.New("store: that account or identity is already linked")
	// ErrPlatformWrap is a wrap that is not 61 bytes starting with the
	// header 0x03.
	ErrPlatformWrap = errors.New("store: the platform wrap is malformed")
	// ErrHomeTaken refuses a new account whose personal workspace, the
	// platform's, has an id a tenant here has already: the insertion
	// trigger would otherwise add the person to that tenant (0031's first
	// branch), as its owner. Nothing is created, and a platform_home_taken
	// security event is recorded after the rollback.
	ErrHomeTaken = errors.New("store: the new account's personal workspace exists here already")
	// ErrHomeRequired refuses a new account with no home of the platform's
	// once the contract was ever observed (contract_state.events_from set):
	// from then on Wappie never chooses a personal workspace itself (the
	// plan's DB2). A sign-up that read the contract off just before its
	// first observe gets it, and is retried with the platform's home.
	ErrHomeRequired = errors.New("store: the contract was observed: a new account's home is the platform's")
)

// ContractDocError refuses a new account whose document could not be
// stored with it (StoreDocuments' outcome: of a generation Wappie does not
// hold, not storable as received, or naming a workspace with another kind
// than Wappie holds). Its transaction rolled back, so nothing was created
// but the intent row; Wappie's contract loops are woken for another
// generation, as storing it outside a sign-up would have.
type ContractDocError struct{ Outcome ContractDocOutcome }

func (e *ContractDocError) Error() string {
	return "store: the new account's document was not stored: " + string(e.Outcome)
}

// ValidPlatformWrap reports whether wrap has the platform wrap's shape (kit
// SPEC section 6.8): wappie.PlatformWrapLen (61) bytes starting with
// wappie.PlatformWrapHeader (0x03), which tells it from Wappie's passkey
// envelope (0x01) and its password and recovery wraps (0x02), all 61 bytes
// over the same account key. It cannot say more: only sk_p opens it.
// Migration 0048's CHECK on platform_wraps.wrap is the same rule.
func ValidPlatformWrap(wrap []byte) bool {
	return wappie.CheckPlatformWrapShape(wrap) == nil
}

// ---------------------------------------------------------------------------
// The pin (kit oidcrp.PinStore)
// ---------------------------------------------------------------------------

// PlatformPins keeps the first product key seen for each (sub,
// product_key_id), insert only: the table's trigger refuses any update, and
// any delete but of a pin 13 months past its use (TrimIdentityRecords).
type PlatformPins struct{ pool *pgxpool.Pool }

func NewPlatformPins(pool *pgxpool.Pool) *PlatformPins { return &PlatformPins{pool: pool} }

// InsertPin implements oidcrp.PinStore: the two statements its documentation
// gives. ON CONFLICT DO NOTHING makes two concurrent first sign-ins agree:
// one inserts, the other reads the winner's key.
func (p *PlatformPins) InsertPin(ctx context.Context, sub, productKeyID string, productKey []byte) ([]byte, bool, error) {
	id, err := uuid.Parse(sub)
	if err != nil {
		return nil, false, fmt.Errorf("store: pin: %w", err)
	}
	tag, err := p.pool.Exec(ctx, `INSERT INTO platform_key_pins (sub, product_key_id, product_key)
		VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, id, productKeyID, productKey)
	if err != nil {
		return nil, false, fmt.Errorf("store: pin: %w", err)
	}
	var pinned []byte
	if err := p.pool.QueryRow(ctx, `SELECT product_key FROM platform_key_pins WHERE sub = $1 AND product_key_id = $2`,
		id, productKeyID).Scan(&pinned); err != nil {
		return nil, false, fmt.Errorf("store: pin: %w", err)
	}
	return pinned, tag.RowsAffected() == 1, nil
}

// ---------------------------------------------------------------------------
// Links and wraps
// ---------------------------------------------------------------------------

// PlatformIdentity is the link of one sub to one account.
type PlatformIdentity struct {
	Sub    uuid.UUID
	UserID uuid.UUID
	// Email is the provider's verified address at the last sign-in.
	Email string
	// LinkedFrom is "new" (users.id = sub) or "legacy".
	LinkedFrom string
}

// PlatformIdentity returns the link of sub, or ErrNotFound.
func (u *Users) PlatformIdentity(ctx context.Context, sub uuid.UUID) (PlatformIdentity, error) {
	out := PlatformIdentity{Sub: sub}
	err := u.pool.QueryRow(ctx, `SELECT user_id, email, linked_from FROM platform_identities WHERE sub = $1`, sub).
		Scan(&out.UserID, &out.Email, &out.LinkedFrom)
	if errors.Is(err, pgx.ErrNoRows) {
		return PlatformIdentity{}, ErrNotFound
	}
	if err != nil {
		return PlatformIdentity{}, fmt.Errorf("store: platform identity: %w", err)
	}
	return out, nil
}

// PlatformSubOf returns the sub linked to an account, or ErrNotFound: an
// account that never signed in through the provider.
func (u *Users) PlatformSubOf(ctx context.Context, userID uuid.UUID) (uuid.UUID, error) {
	var sub uuid.UUID
	err := u.pool.QueryRow(ctx, `SELECT sub FROM platform_identities WHERE user_id = $1`, userID).Scan(&sub)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrNotFound
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("store: platform sub: %w", err)
	}
	return sub, nil
}

// PlatformWrap returns the account key's wrap for one product key epoch, or
// ErrNotFound.
func (u *Users) PlatformWrap(ctx context.Context, userID uuid.UUID, productKeyID string) ([]byte, error) {
	var wrap []byte
	err := u.pool.QueryRow(ctx, `SELECT wrap FROM platform_wraps WHERE user_id = $1 AND product_key_id = $2`, userID, productKeyID).Scan(&wrap)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: platform wrap: %w", err)
	}
	return wrap, nil
}

// PlatformAccount loads a linked account for a sign-in: active or not, as the
// caller decides what a disabled one is answered. A service is never linked.
func (u *Users) PlatformAccount(ctx context.Context, userID uuid.UUID) (User, error) {
	user, err := u.identity(ctx, userID)
	if err != nil {
		return User{}, ErrNotFound
	}
	return user, nil
}

// PlatformSignIn is a linked account at the start of its session: the
// default workspace selected as for a password sign-in.
func (u *Users) PlatformSignIn(ctx context.Context, user User) (User, error) {
	return u.defaultWorkspace(ctx, user)
}

// UnlinkedLegacyAccount reports whether an active, unlinked account of a
// person signs in with a password under this address: the hint that a
// verified owner of the address should link rather than create a twin.
func (u *Users) UnlinkedLegacyAccount(ctx context.Context, email string) (bool, error) {
	email = normaliseEmail(email)
	var tenant, userID uuid.UUID
	err := u.pool.QueryRow(ctx, `SELECT tenant_id, user_id FROM user_logins WHERE email = $1`, email).Scan(&tenant, &userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: legacy account: %w", err)
	}
	var legacy bool
	err = pg.InTenantTx(ctx, u.pool, tenant.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT role <> 'service' AND status = 'active' AND auth_source = 'local'
			AND NOT EXISTS (SELECT 1 FROM platform_identities WHERE user_id = users.id)
			FROM users WHERE id = $1`, userID).Scan(&legacy)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: legacy account: %w", err)
	}
	return legacy, nil
}

// SyncPlatformEmail records the provider's current verified address at a
// sign-in. The link always takes it. An account created through the provider
// also takes it as users.email, unless another account holds that address
// (ErrEmailTaken: the old one stays). A linked legacy account keeps its
// users.email, which its legacy password wrap is bound to; migration 0049
// deleted the wraps of the accounts linked by then, and their address stays
// too. One whose address a closing took away (closedAddress), and that the
// platform opened again, takes the new one.
func (u *Users) SyncPlatformEmail(ctx context.Context, ident PlatformIdentity, email string) error {
	email = normaliseEmail(email)
	if email == "" {
		return nil
	}
	if email != ident.Email {
		if _, err := u.pool.Exec(ctx, `UPDATE platform_identities SET email = $2, email_changed_at = now() WHERE sub = $1`, ident.Sub, email); err != nil {
			return fmt.Errorf("store: platform e-mail: %w", err)
		}
	}
	home, err := u.identityTenant(ctx, ident.UserID)
	if err != nil {
		return fmt.Errorf("store: platform e-mail: %w", err)
	}
	err = pg.InTenantTx(ctx, u.pool, home.String(), func(tx pgx.Tx) error {
		_, e := tx.Exec(ctx, `UPDATE users SET email = $2, updated_at = now() WHERE id = $1 AND email <> $2 AND ($3 OR email = $4)`,
			ident.UserID, email, ident.LinkedFrom == "new", closedAddress(ident.UserID))
		return e
	})
	if err = accountInsertError(err); err != nil {
		if errors.Is(err, ErrEmailTaken) {
			return ErrEmailTaken
		}
		return fmt.Errorf("store: platform e-mail: %w", err)
	}
	return nil
}

// SyncPlatformName records the provider's display name (userinfo's "name")
// at a sign-in: id. alone owns the name of an account that signs in
// through it, and Wappie follows it (DS52). An empty or invalid name (a
// control character, over 80 runes) keeps the stored one, as a missing
// claim must never blank an account. It returns the name the account has
// taken, or "" when it kept its own. Only a person signing in through the
// provider is touched: a local account, or a service, never is.
func (u *Users) SyncPlatformName(ctx context.Context, userID uuid.UUID, name string) (string, error) {
	name = strings.TrimSpace(name)
	if !validProfileName(name, true) {
		return "", nil
	}
	home, err := u.identityTenant(ctx, userID)
	if err != nil {
		return "", fmt.Errorf("store: platform name: %w", err)
	}
	var took bool
	err = pg.InTenantTx(ctx, u.pool, home.String(), func(tx pgx.Tx) error {
		var platform bool
		var stored string
		if err := tx.QueryRow(ctx, `SELECT auth_source = 'platform' AND role <> 'service', name FROM users WHERE id = $1 FOR UPDATE`, userID).
			Scan(&platform, &stored); err != nil {
			return err
		}
		if !platform {
			return nil
		}
		took = true
		if stored == name {
			return nil
		}
		_, err := tx.Exec(ctx, `UPDATE users SET name = $2, updated_at = now() WHERE id = $1`, userID, name)
		return err
	})
	if err != nil {
		return "", fmt.Errorf("store: platform name: %w", err)
	}
	if !took {
		return "", nil
	}
	return name, nil
}

// ---------------------------------------------------------------------------
// Tickets
// ---------------------------------------------------------------------------

// PlatformTicket is what a sign-in with no session yet may do next, bound to
// the provider's answer.
type PlatformTicket struct {
	Kind         string
	Sub          uuid.UUID
	ProductKeyID string
	ProductKey   []byte
	Email        string
	Name         string
	// UserID is the linked account of a rewrap ticket.
	UserID uuid.UUID
	// AuthTime is the provider's auth_time in the userinfo the ticket was
	// issued on; zero when it named none.
	AuthTime time.Time
	// IssuedAt is when the ticket was made, on the database's clock: the
	// verification its session stands on (StartPlatformSession).
	IssuedAt time.Time
}

func ticketDigest(secret string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimSpace(secret))
	if err != nil || len(raw) != ticketLen {
		return nil, ErrTicketInvalid
	}
	sum := sha256.Sum256(raw)
	clear(raw)
	return sum[:], nil
}

// CreatePlatformTicket stores a ticket and returns its secret, once. Tickets
// that expired more than an hour ago are swept on the way.
func (u *Users) CreatePlatformTicket(ctx context.Context, t PlatformTicket) (string, error) {
	switch {
	case t.Kind != TicketNew && t.Kind != TicketLink && t.Kind != TicketRewrap:
		return "", errors.New("store: unknown ticket kind")
	case (t.Kind == TicketRewrap) != (t.UserID != uuid.Nil):
		return "", errors.New("store: only a rewrap ticket names an account")
	case len(t.ProductKey) != 32:
		return "", errors.New("store: a product key is 32 bytes")
	}
	raw := make([]byte, ticketLen)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("store: entropy: %w", err)
	}
	sum := sha256.Sum256(raw)
	secret := base64.RawURLEncoding.EncodeToString(raw)
	clear(raw)
	var user any
	if t.UserID != uuid.Nil {
		user = t.UserID
	}
	name := strings.TrimSpace(t.Name)
	if !validProfileName(name, false) {
		name = ""
	}
	var authTime *time.Time
	if !t.AuthTime.IsZero() {
		authTime = &t.AuthTime
	}
	err := pg.InTx(ctx, u.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM platform_login_tickets WHERE expires_at < now() - interval '1 hour'`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO platform_login_tickets
			(ticket_hash, kind, sub, product_key_id, product_key, email, name, user_id, auth_time, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now() + $10::int * interval '1 second')`,
			sum[:], t.Kind, t.Sub, t.ProductKeyID, t.ProductKey, normaliseEmail(t.Email), name, user, authTime, int(PlatformTicketTTL.Seconds()))
		return err
	})
	if err != nil {
		return "", fmt.Errorf("store: create ticket: %w", err)
	}
	return secret, nil
}

// PlatformTicketFor reads a live ticket of one of kinds without spending it.
func (u *Users) PlatformTicketFor(ctx context.Context, secret string, kinds ...string) (PlatformTicket, error) {
	sum, err := ticketDigest(secret)
	if err != nil {
		return PlatformTicket{}, err
	}
	return readTicket(ctx, u.pool, sum, false, kinds)
}

// FailPlatformTicket counts a wrong legacy password against a ticket; the
// fifth spends it.
func (u *Users) FailPlatformTicket(ctx context.Context, secret string) error {
	sum, err := ticketDigest(secret)
	if err != nil {
		return nil //nolint:nilerr // a malformed ticket names no row to count against
	}
	_, err = u.pool.Exec(ctx, `UPDATE platform_login_tickets
		SET attempts = attempts + 1, used_at = CASE WHEN attempts + 1 >= $2 THEN now() ELSE used_at END
		WHERE ticket_hash = $1 AND used_at IS NULL`, sum, platformTicketAttempts)
	return err
}

type queryRower interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// readTicket reads (or, with spend, consumes) a live ticket of one of kinds,
// and checks it against the pin it was issued from: pins are insert only,
// so a mismatch means a tampered row. Spending holds the pin's row to the
// commit, so the trim of old pins (TrimIdentityRecords) leaves that pin; where
// the trim came first, this waits for it, and the ticket is then not valid.
func readTicket(ctx context.Context, q queryRower, sum []byte, spend bool, kinds []string) (PlatformTicket, error) {
	var t PlatformTicket
	var user *uuid.UUID
	var authTime *time.Time
	var expires time.Time
	var pinned []byte
	query := `SELECT t.kind, t.sub, t.product_key_id, t.product_key, t.email, t.name, t.user_id, t.auth_time, t.expires_at, p.product_key
		FROM platform_login_tickets t JOIN platform_key_pins p ON p.sub = t.sub AND p.product_key_id = t.product_key_id
		WHERE t.ticket_hash = $1 AND t.used_at IS NULL AND t.expires_at > now() AND t.kind = ANY ($2)`
	if spend {
		query = `WITH spent AS (UPDATE platform_login_tickets SET used_at = now()
			WHERE ticket_hash = $1 AND used_at IS NULL AND expires_at > now() AND kind = ANY ($2)
			RETURNING kind, sub, product_key_id, product_key, email, name, user_id, auth_time, expires_at)
			SELECT t.kind, t.sub, t.product_key_id, t.product_key, t.email, t.name, t.user_id, t.auth_time, t.expires_at, p.product_key
			FROM spent t JOIN platform_key_pins p ON p.sub = t.sub AND p.product_key_id = t.product_key_id
			FOR KEY SHARE OF p`
	}
	err := q.QueryRow(ctx, query, sum, kinds).Scan(&t.Kind, &t.Sub, &t.ProductKeyID, &t.ProductKey, &t.Email, &t.Name, &user, &authTime, &expires, &pinned)
	if errors.Is(err, pgx.ErrNoRows) {
		return PlatformTicket{}, ErrTicketInvalid
	}
	if err != nil {
		return PlatformTicket{}, fmt.Errorf("store: ticket: %w", err)
	}
	if subtle.ConstantTimeCompare(pinned, t.ProductKey) != 1 {
		return PlatformTicket{}, ErrTicketInvalid
	}
	if user != nil {
		t.UserID = *user
	}
	if authTime != nil {
		t.AuthTime = *authTime
	}
	t.IssuedAt = expires.Add(-PlatformTicketTTL)
	return t, nil
}

// ---------------------------------------------------------------------------
// A new account
// ---------------------------------------------------------------------------

// NewPlatformUser is what the browser sends for an account created through
// the provider: the public half of the account key it generated, and that
// key under its product key. No password material exists.
type NewPlatformUser struct {
	Ticket    string
	PublicKey []byte
	Wrap      []byte
	// Name is the page's display name: used only when the ticket carries
	// no name of id.'s (DS52).
	Name string
	// Home is the platform's personal workspace of the ticket's sub, the
	// first workspace of Doc: the person's personal workspace is created
	// with this id (the reply's Q1), and refused with ErrHomeTaken when a
	// tenant has it already. Zero before the contract's first observe: a
	// new id, as before the contract (the plan's DB2).
	Home uuid.UUID
	// Doc is the PUT's document Home comes from, required with Home: it is
	// stored with the account, in its transaction, with every workspace it
	// names (the plan's 4.5), and the account is refused when it cannot
	// be (ContractDocError).
	Doc *ContractDoc
}

// Check refuses what SignupPlatform refuses of the request itself, so a
// sign-up asks nothing of the platform for a request it would refuse.
func (in NewPlatformUser) Check() error {
	if len(in.PublicKey) != 32 {
		return errors.New("store: a public key is 32 bytes")
	}
	if !ValidPlatformWrap(in.Wrap) {
		return ErrPlatformWrap
	}
	if !validProfileName(strings.TrimSpace(in.Name), false) {
		return ErrInvalidMembership
	}
	return nil
}

// checkHome refuses a home that is not the active document's personal
// workspace of sub: a caller's fault, never a person's.
func (in NewPlatformUser) checkHome(sub uuid.UUID) error {
	d := in.Doc
	if d == nil || d.Sub != sub || d.Status != "active" || len(d.Workspaces) == 0 ||
		d.Workspaces[0].Kind != "personal" || d.Workspaces[0].ID != in.Home {
		return errors.New("store: a new account's home is the active document's personal workspace of its sub")
	}
	return nil
}

// SignupPlatform creates the account of a ticket of kind "new", with
// users.id = sub and auth_source = 'platform', in one transaction with its
// link, its wrap and its event. The insertion trigger creates the personal
// workspace, as for every person: with the id in.Home once the contract
// gives one (the platform's personal workspace, refused with ErrHomeTaken
// when a tenant has that id), else a new one (interim, as before the
// contract), which is refused with ErrHomeRequired once the contract was
// ever observed. With a home, the same transaction stores in.Doc, the PUT's
// answer, and records the workspaces it names, accounts then workspaces in
// id order after contract_state's lock (the plan's DB23). It also returns
// the ticket spent: its AuthTime is the proof the account's first session
// starts with, and its IssuedAt when it was verified (StartPlatformSession).
func (u *Users) SignupPlatform(ctx context.Context, in NewPlatformUser) (User, PlatformTicket, error) {
	if len(in.PublicKey) != 32 {
		return User{}, PlatformTicket{}, errors.New("store: a public key is 32 bytes")
	}
	if !ValidPlatformWrap(in.Wrap) {
		return User{}, PlatformTicket{}, ErrPlatformWrap
	}
	sum, err := ticketDigest(in.Ticket)
	if err != nil {
		return User{}, PlatformTicket{}, err
	}
	name := strings.TrimSpace(in.Name)
	if !validProfileName(name, false) {
		return User{}, PlatformTicket{}, ErrInvalidMembership
	}
	var out User
	var spent PlatformTicket
	var sub uuid.UUID
	signup := func(tx pgx.Tx) error {
		t, err := readTicket(ctx, tx, sum, true, []string{TicketNew})
		if err != nil {
			return err
		}
		spent, sub = t, t.Sub
		// id.'s name wins: the page's display_name is only the fallback
		// when id. gave none (DS52). The ticket's name was trimmed and
		// checked when it was issued.
		if t.Name != "" {
			name = t.Name
		}
		email, err := signupEmail(t.Email)
		if err != nil {
			return err
		}
		var linked bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM platform_identities WHERE sub = $1)`, t.Sub).Scan(&linked); err != nil {
			return err
		}
		if linked {
			return ErrAlreadyLinked
		}
		home := uuid.New()
		if in.Home != uuid.Nil {
			if err := in.checkHome(t.Sub); err != nil {
				return err
			}
			// tenants carries no row-level security (0001): any tenant of
			// that id is seen, whoever's it is. The sub's own personal
			// workspace, committed since the link check above by a second
			// tab, is that tab's account: already linked, not a conflict.
			var owner *uuid.UUID
			err := tx.QueryRow(ctx, `SELECT personal_owner_id FROM tenants WHERE id = $1`, in.Home).Scan(&owner)
			switch {
			case err == nil && owner != nil && *owner == t.Sub:
				return ErrAlreadyLinked
			case err == nil:
				return ErrHomeTaken
			case !errors.Is(err, pgx.ErrNoRows):
				return err
			}
			home = in.Home
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, home.String()); err != nil {
			return err
		}
		out = User{ID: t.Sub, TenantID: home, Email: email, Name: name, PublicKey: in.PublicKey, Role: "owner", Status: "active", AuthSource: PlatformAuthSource}
		err = tx.QueryRow(ctx, `INSERT INTO users (id, tenant_id, email, name, public_key, role, auth_source)
			VALUES ($1, $2, $3, $4, $5, 'owner', 'platform') RETURNING created_at`,
			t.Sub, home, email, name, in.PublicKey).Scan(&out.CreatedAt)
		if err != nil {
			if uniqueOn(err, "users_pkey") {
				return ErrAlreadyLinked
			}
			// A tenant of the home's id committed after the check above:
			// the sub's own is caught as users_pkey first.
			if in.Home != uuid.Nil && uniqueOn(err, "tenants_pkey") {
				return ErrHomeTaken
			}
			return accountInsertError(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO platform_identities (sub, user_id, email, linked_from) VALUES ($1, $1, $2, 'new')`, t.Sub, email); err != nil {
			if uniqueOn(err, "") {
				return ErrAlreadyLinked
			}
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO platform_wraps (user_id, product_key_id, wrap) VALUES ($1, $2, $3)`, t.Sub, t.ProductKeyID, in.Wrap); err != nil {
			return err
		}
		if in.Home != uuid.Nil {
			state, err := lockStateTx(ctx, tx)
			if err != nil {
				return err
			}
			outcomes, err := storeDocsTx(ctx, tx, state, ContractAnswer, []ContractDoc{*in.Doc})
			if err != nil {
				return err
			}
			if o := outcomes[0]; o != ContractDocStored && o != ContractDocKept {
				return &ContractDocError{Outcome: o}
			}
		} else {
			// The database, not the caller, says whether Wappie may still
			// choose the home. The row's share lock makes the first switch
			// to observe wait for this account, which its round then
			// subscribes; a switch committed first refuses it. Taken last,
			// as the home's own lock above, so both orders agree.
			var observed bool
			if err := tx.QueryRow(ctx, `SELECT events_from IS NOT NULL FROM contract_state FOR SHARE`).Scan(&observed); err != nil {
				return err
			}
			if observed {
				return ErrHomeRequired
			}
		}
		return securityEvent(ctx, tx, "platform_linked", &t.Sub, t.Sub, map[string]string{"from": "new", "product_key_id": t.ProductKeyID})
	}
	// With a 40P01 retry, as every transaction that writes the contract's
	// accounts and workspaces (DB23).
	err = retryDeadlock(ctx, func() error { return pg.InTx(ctx, u.pool, signup) })
	var docErr *ContractDocError
	switch {
	case errors.Is(err, ErrHomeTaken):
		// After the rollback, in a transaction of its own: the refusal is
		// what an operator must see (security_events is insert-only).
		if e := u.RecordSecurityEvent(ctx, "platform_home_taken", nil, sub, nil); e != nil {
			obs.LoggerFrom(ctx).Error("could not record a security event", "event", "platform_home_taken", "error", e)
		}
	case errors.As(err, &docErr) && docErr.Outcome == ContractDocOtherGeneration:
		// storeDocsTx's notice rolled back with the transaction.
		if e := NewContract(u.pool).Wake(ctx, "generation"); e != nil {
			obs.LoggerFrom(ctx).Warn("contract: could not wake the contract's loops", "error", e)
		}
	}
	if err != nil {
		return User{}, PlatformTicket{}, err
	}
	return out, spent, nil
}

// ---------------------------------------------------------------------------
// Linking a legacy account
// ---------------------------------------------------------------------------

// LegacyProof is the old password's auth key, or the recovery code's proof.
type LegacyProof struct {
	Email    string
	Secret   string
	Recovery bool
}

func (p LegacyProof) column() string {
	if p.Recovery {
		return "recovery_hash"
	}
	return "auth_hash"
}

// verifyLegacy checks a legacy proof as a password sign-in does, and returns
// the account with the hash it was checked against.
func (u *Users) verifyLegacy(ctx context.Context, proof LegacyProof) (User, string, error) {
	email := normaliseEmail(proof.Email)
	var tenant, userID uuid.UUID
	err := u.pool.QueryRow(ctx, `SELECT tenant_id, user_id FROM user_logins WHERE email = $1`, email).Scan(&tenant, &userID)
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:errcheck // the decoy hash is thrown away by design
		_, _ = hashSecret(proof.Secret)
		return User{}, "", ErrBadCredentials
	}
	if err != nil {
		return User{}, "", fmt.Errorf("store: link: %w", err)
	}
	user, err := u.verify(ctx, tenant, userID, email, proof.Secret, proof.column())
	if err != nil {
		return User{}, "", err
	}
	var stored string
	err = pg.InTenantTx(ctx, u.pool, tenant.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT `+proof.column()+` FROM users WHERE id = $1`, userID).Scan(&stored)
	})
	if err != nil {
		return User{}, "", ErrBadCredentials
	}
	return user, stored, nil
}

// PrepareLegacyLink checks a live link ticket and a legacy proof, and returns
// the account: its id, its public key and the wrap the proof's other branch
// opens in the browser (the password wrap, or the recovery wrap). Nothing is
// spent or changed. The wrap is handed back only against the proof, as a
// password sign-in hands it back: never to a ticket alone.
func (u *Users) PrepareLegacyLink(ctx context.Context, ticket string, proof LegacyProof) (User, error) {
	t, err := u.PlatformTicketFor(ctx, ticket, TicketNew, TicketLink)
	if err != nil {
		return User{}, err
	}
	user, _, err := u.verifyLegacy(ctx, proof)
	if err != nil {
		return User{}, err
	}
	if user.Role == RoleService {
		return User{}, ErrBadCredentials
	}
	if user.AuthSource != LocalAuthSource {
		return User{}, ErrAlreadyLinked
	}
	var linked bool
	if err := u.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM platform_identities WHERE sub = $1 OR user_id = $2)`, t.Sub, user.ID).Scan(&linked); err != nil {
		return User{}, fmt.Errorf("store: link: %w", err)
	}
	if linked {
		return User{}, ErrAlreadyLinked
	}
	return user, nil
}

// LegacyLink is the link step: the ticket, the proof checked again, and the
// account key wrapped under the product key in the browser.
type LegacyLink struct {
	Ticket string
	Proof  LegacyProof
	Wrap   []byte
}

// LinkLegacy links a legacy account to the ticket's sub in one transaction:
// it spends the ticket, re-reads the account under its lock (active, a
// person, local, not linked, and the hash the proof was checked against
// unchanged), inserts the link and the wrap, marks the account 'platform',
// revokes every session and Wappie passkey of it, and records the event. It
// returns the account and the ticket spent, for its new session. A wrong
// proof spends nothing but one of the ticket's attempts (the caller's
// FailPlatformTicket).
func (u *Users) LinkLegacy(ctx context.Context, in LegacyLink) (User, PlatformTicket, error) {
	var spent PlatformTicket
	if !ValidPlatformWrap(in.Wrap) {
		return User{}, spent, ErrPlatformWrap
	}
	sum, err := ticketDigest(in.Ticket)
	if err != nil {
		return User{}, spent, err
	}
	if _, err := readTicket(ctx, u.pool, sum, false, []string{TicketNew, TicketLink}); err != nil {
		return User{}, spent, err
	}
	user, stored, err := u.verifyLegacy(ctx, in.Proof)
	if err != nil {
		return User{}, spent, err
	}
	if user.Role == RoleService {
		return User{}, spent, ErrBadCredentials
	}
	home, err := u.identityTenant(ctx, user.ID)
	if err != nil {
		return User{}, spent, ErrBadCredentials
	}
	err = pg.InTx(ctx, u.pool, func(tx pgx.Tx) error {
		t, err := readTicket(ctx, tx, sum, true, []string{TicketNew, TicketLink})
		if err != nil {
			return err
		}
		spent = t
		if err := lockPasskeyRegistration(ctx, tx, user.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true), set_config('app.user_id', $2, true)`,
			home.String(), user.ID.String()); err != nil {
			return err
		}
		var current *string
		var status, role, source string
		if err := tx.QueryRow(ctx, `SELECT `+in.Proof.column()+`, status, role, auth_source FROM users WHERE id = $1 FOR UPDATE`, user.ID).
			Scan(&current, &status, &role, &source); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrBadCredentials
			}
			return err
		}
		if current == nil || subtle.ConstantTimeCompare([]byte(*current), []byte(stored)) != 1 || status != "active" || role == RoleService {
			return ErrBadCredentials
		}
		if source != LocalAuthSource {
			return ErrAlreadyLinked
		}
		var linked bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM platform_identities WHERE sub = $1 OR user_id = $2)`, t.Sub, user.ID).Scan(&linked); err != nil {
			return err
		}
		if linked {
			return ErrAlreadyLinked
		}
		if _, err := tx.Exec(ctx, `INSERT INTO platform_identities (sub, user_id, email, linked_from) VALUES ($1, $2, $3, 'legacy')`, t.Sub, user.ID, t.Email); err != nil {
			if uniqueOn(err, "") {
				return ErrAlreadyLinked
			}
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO platform_wraps (user_id, product_key_id, wrap) VALUES ($1, $2, $3)`, user.ID, t.ProductKeyID, in.Wrap); err != nil {
			return err
		}
		// The account adopts id.'s name, which it follows from now on
		// (DS52); with none, it keeps its own.
		name := strings.TrimSpace(t.Name)
		if !validProfileName(name, true) {
			name = ""
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET auth_source = 'platform',
			name = CASE WHEN $2 <> '' THEN $2 ELSE name END, updated_at = now() WHERE id = $1`, user.ID, name); err != nil {
			return err
		}
		// Wappie's own passkeys unlock the legacy wrap: after the link the
		// account is opened through the provider, which does passkeys itself.
		if _, err := tx.Exec(ctx, `UPDATE user_passkeys SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, user.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM passkey_challenges WHERE user_id = $1`, user.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, user.ID); err != nil {
			return err
		}
		from := "legacy"
		if in.Proof.Recovery {
			from = "legacy_recovery"
		}
		return securityEvent(ctx, tx, "platform_linked", &user.ID, t.Sub, map[string]string{"from": from, "product_key_id": t.ProductKeyID})
	})
	if err != nil {
		return User{}, PlatformTicket{}, err
	}
	user.AuthSource = PlatformAuthSource
	user, err = u.defaultWorkspace(ctx, user)
	return user, spent, err
}

// ---------------------------------------------------------------------------
// A new epoch
// ---------------------------------------------------------------------------

// AddPlatformWrap stores the wrap of a linked account for the epoch of a
// rewrap ticket, spending it. The caller has checked that the session asking
// is the ticket's account.
func (u *Users) AddPlatformWrap(ctx context.Context, ticket string, userID uuid.UUID, wrap []byte) error {
	if !ValidPlatformWrap(wrap) {
		return ErrPlatformWrap
	}
	sum, err := ticketDigest(ticket)
	if err != nil {
		return err
	}
	return pg.InTx(ctx, u.pool, func(tx pgx.Tx) error {
		t, err := readTicket(ctx, tx, sum, true, []string{TicketRewrap})
		if err != nil {
			return err
		}
		if t.UserID != userID {
			return ErrTicketInvalid
		}
		tag, err := tx.Exec(ctx, `INSERT INTO platform_wraps (user_id, product_key_id, wrap) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, userID, t.ProductKeyID, wrap)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrAlreadyLinked
		}
		return securityEvent(ctx, tx, "platform_linked", &userID, t.Sub, map[string]string{"from": "rewrap", "product_key_id": t.ProductKeyID})
	})
}

// ---------------------------------------------------------------------------
// Security events
// ---------------------------------------------------------------------------

// RecordSecurityEvent writes an event: a refusal or a link an operator
// should be able to see. detail never holds a token, key or address.
func (u *Users) RecordSecurityEvent(ctx context.Context, kind string, userID *uuid.UUID, sub uuid.UUID, detail map[string]string) error {
	return pg.InTx(ctx, u.pool, func(tx pgx.Tx) error { return securityEvent(ctx, tx, kind, userID, sub, detail) })
}

func securityEvent(ctx context.Context, tx pgx.Tx, kind string, userID *uuid.UUID, sub uuid.UUID, detail map[string]string) error {
	if detail == nil {
		detail = map[string]string{}
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	var user any
	if userID != nil {
		user = *userID
	}
	_, err = tx.Exec(ctx, `INSERT INTO security_events (kind, user_id, sub, detail) VALUES ($1, $2, $3, $4)`, kind, user, sub, raw)
	return err
}

// uniqueOn reports a unique violation, on constraint when it is not empty.
func uniqueOn(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		return false
	}
	return constraint == "" || pgErr.ConstraintName == constraint
}
