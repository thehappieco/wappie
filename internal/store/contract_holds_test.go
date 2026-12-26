package store_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/store"
)

// hold writes an open hold of a removal of user from tenant, with nothing
// sealed yet, for the tests that need no removal.
func hold(ctx context.Context, tx pgx.Tx, tenant, user uuid.UUID) (uuid.UUID, error) {
	id := uuid.New()
	_, err := tx.Exec(ctx, `INSERT INTO contract_holds (id, workspace_id, user_id, sub, role, opened_by, operator, strands)
		VALUES ($1, $2, $3, gen_random_uuid(), 'member', 'operator', 'op', 1)`, id, tenant, user)
	return id, err
}

// TestMoveRefusedWithHeldKeys: a number an open hold keeps keys or flags of
// does not move, by the preview and by the move, with the one reason and
// nobody named; the Team's other numbers do, and so does this one once the
// hold ended. Deleted, it is not found, whatever the hold still names.
func TestMoveRefusedWithHeldKeys(t *testing.T) {
	const grant = `INSERT INTO contract_held_grants (hold_id, tenant_id, device_id, epoch, sealed_dsk, created_at)
		VALUES ($1, $2, $3, 1, 'sealed', now())`
	const flags = `INSERT INTO contract_held_permissions (hold_id, tenant_id, device_id, can_read, can_send, can_manage)
		VALUES ($1, $2, $3, true, false, false)`
	for _, c := range []struct{ name, sealed string }{{"a held key", grant}, {"held flags alone", flags}} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			w := newTransferWorld(t)
			gone := w.member(t, "member")
			var name string
			var id uuid.UUID
			inTenantTx(ctx, t, w.pool, w.tenant, func(tx pgx.Tx) error {
				if err := tx.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, gone).Scan(&name); err != nil {
					return err
				}
				var err error
				id, err = hold(ctx, tx, w.tenant, gone)
				return err
			})
			// The person is out while the hold is open, as a removal leaves it.
			w.inTenantSQL(t, `DELETE FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`, w.tenant, gone)
			if p := w.preview(t); !p.Eligible {
				t.Fatalf("a hold that names no number: %+v", p)
			}
			w.inTenantSQL(t, c.sealed, id, w.tenant, w.device)

			p := w.preview(t)
			if p.Eligible || p.ReasonCode != store.ReasonNumberHeld || p.Reason != "Uma remoção deste Team espera confirmação." ||
				len(p.Others) != 0 || strings.Contains(p.Reason, name) {
				t.Fatalf("the preview: %+v", p)
			}
			var denied *store.TransferDenied
			if _, err := w.move(t); !errors.As(err, &denied) || denied.Code != store.ReasonNumberHeld || len(denied.Others) != 0 {
				t.Fatalf("the move: %v", err)
			}
			if n := w.countIn(t, w.tenant, `SELECT count(*) FROM devices WHERE id = $1`, w.device); n != 1 {
				t.Fatal("a refused move took the number")
			}
			if _, err := w.devices.PreviewPersonalTransfer(ctx, w.tenant, w.owner, uuid.New()); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("a number that is not here: %v", err)
			}

			w.inTenantSQL(t, `UPDATE contract_holds SET closed_at = now(), closed_as = 'returned' WHERE id = $1`, id)
			if p := w.preview(t); !p.Eligible {
				t.Fatalf("after the hold ended: %+v", p)
			}

			w.inTenantSQL(t, `UPDATE contract_holds SET closed_at = NULL, closed_as = NULL WHERE id = $1`, id)
			if _, err := w.devices.Quarantine(ctx, w.tenant, w.owner, w.device, nil); err != nil {
				t.Fatal(err)
			}
			if p, err := w.devices.PreviewPersonalTransfer(ctx, w.tenant, w.owner, w.device); !errors.Is(err, store.ErrNotFound) || p.ReasonCode != "" {
				t.Fatalf("a deleted number the hold names: %+v %v", p, err)
			}
		})
	}

	t.Run("another number's hold", func(t *testing.T) {
		ctx := context.Background()
		w := newTransferWorld(t)
		gone := w.member(t, "member")
		var other uuid.UUID
		w.inTenantSQL(t, `DELETE FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`, w.tenant, gone)
		inTenantTx(ctx, t, w.pool, w.tenant, func(tx pgx.Tx) error {
			if err := tx.QueryRow(ctx, `INSERT INTO devices (tenant_id, label) VALUES ($1, 'Outro') RETURNING id`, w.tenant).Scan(&other); err != nil {
				return err
			}
			id, err := hold(ctx, tx, w.tenant, gone)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, flags, id, w.tenant, other)
			return err
		})
		if _, err := w.move(t); err != nil {
			t.Fatalf("the move: %v", err)
		}
	})
}

// The holds (DS61): what a removal keeps aside, and how that ends.

// heldWorld is a team at enforce whose member alone reads its number.
type heldWorld struct {
	*applyWorld
	owner, p     applyPerson
	team, device uuid.UUID
}

func newHeldWorld(t *testing.T) *heldWorld {
	t.Helper()
	w := &heldWorld{applyWorld: newApplyWorld(t)}
	w.owner, w.p = w.person(t), w.person(t)
	w.team = w.applyWorld.team(t, "Vendas", applyMember{w.owner.user, "owner", ""}, applyMember{w.p.user, "member", ""})
	w.device = w.number(t, w.team)
	w.reads(t, w.team, w.device, w.p.user)
	w.lists(t, w.owner, "owner")
	return w
}

// lists stores p's next document with the team in role, "" for without it.
func (w *heldWorld) lists(t *testing.T, p applyPerson, role string) store.ContractDoc {
	t.Helper()
	if role == "" {
		return w.put(t, p, docSpec{})
	}
	return w.put(t, p, docSpec{teams: []docTeam{{id: w.team, role: role}}})
}

// removed stores a document of p without the team and applies it; it
// returns the hold opened, which must be one.
func (w *heldWorld) removed(t *testing.T, p applyPerson) (store.Hold, store.ApplyResult) {
	t.Helper()
	w.lists(t, p, "")
	r := w.apply(t, p)
	open := w.open(t)
	i := slices.IndexFunc(open, func(h store.Hold) bool { return h.Sub == p.sub })
	if i < 0 || r.Counts.Lost != 1 || r.Counts.Held != 1 {
		t.Fatalf("the removal opened no hold: %v, open %+v", kinds(r), open)
	}
	return open[i], r
}

func (w *heldWorld) open(t *testing.T) []store.Hold {
	t.Helper()
	holds, err := w.c.Holds(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	return holds
}

func (w *heldWorld) recheck(t *testing.T) store.HoldRecheck {
	t.Helper()
	r, err := w.c.RecheckHolds(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// settle makes the stored generation settled, or not: unconfirmed, or
// confirmed with another one's dry run read.
func (w *applyWorld) settle(t *testing.T, how string) {
	t.Helper()
	w.exec(t, `UPDATE contract_state SET generation_confirmed = $1, apply_read_generation = CASE WHEN $2 THEN gen_random_uuid() ELSE generation END`,
		how != "unconfirmed", how == "unread")
}

// sealed is the person's envelopes and flags as stored, live or in a hold,
// in one order: what must come back byte for byte.
func (w *applyWorld) sealed(t *testing.T, tenant uuid.UUID, from string, id uuid.UUID) []string {
	t.Helper()
	grants, flags, column := "device_key_grants", "device_permissions", "user_id"
	if from == "held" {
		grants, flags, column = "contract_held_grants", "contract_held_permissions", "hold_id"
	}
	var out []string
	w.in(t, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(context.Background(), fmt.Sprintf(`SELECT 'grant ' || device_id || ' ' || epoch || ' ' || encode(sealed_dsk, 'hex')
				|| ' ' || coalesce(granted_by::text, '') || ' ' || created_at FROM %s WHERE %s = $1
			UNION ALL SELECT 'flags ' || device_id || ' ' || can_read || can_send || can_manage FROM %s WHERE %[2]s = $1 ORDER BY 1`,
			grants, column, flags), id)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out
}

func (w *heldWorld) live(t *testing.T, p applyPerson) []string {
	t.Helper()
	return w.sealed(t, w.team, "live", p.user)
}

func (w *heldWorld) kept(t *testing.T, h store.Hold) []string {
	t.Helper()
	return w.sealed(t, w.team, "held", h.ID)
}

// events counts the team's recorded events.
func (w *heldWorld) events(t *testing.T) int {
	t.Helper()
	return w.count(t, w.team, `SELECT count(*) FROM item_events`)
}

// deleteNumber puts a number in its deletion's quarantine.
func (w *applyWorld) deleteNumber(t *testing.T, tenant, device uuid.UUID) {
	t.Helper()
	excludeNumber(t, w.pool, tenant, device)
}

// acts lists the operator's acts recorded, as "act mode operator".
func (w *applyWorld) acts(t *testing.T) []string {
	t.Helper()
	rows, err := w.pool.Query(context.Background(), `SELECT act || ' ' || mode || ' ' || operator FROM contract_operator_acts ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A held person is out at once: their session, key, assistant and
// invitation end, their account is refused where their open socket asks, and
// nothing of theirs is left live but the saved AI key, which only a member
// reads.
func TestHoldCutsEverything(t *testing.T) {
	w := newHeldWorld(t)
	ctx := context.Background()
	users := store.NewUsers(w.pool)
	past := w.at(t, "-1 hour")
	token, session, err := users.StartSession(ctx, store.User{ID: w.p.user, TenantID: w.team}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := users.ConnectionAccess(ctx, w.team, w.p.user, session.ID); err != nil {
		t.Fatalf("before the removal: %v", err)
	}
	key, conn, item := w.key(t, w.team, w.p.user, uuid.Nil, past), w.connection(t, w.team, w.p.user, past), w.keychain(t, w.team, w.p.user, past)
	w.exec(t, `INSERT INTO invites (invite_id, tenant_id, role, created_by, expires_at) VALUES ($1, $2, 'member', $3, clock_timestamp() + interval '7 days')`,
		randBytes(t, 32), w.team, w.p.user)

	h, r := w.removed(t, w.p)
	want := store.Hold{ID: h.ID, Workspace: w.team, Sub: w.p.sub, User: &w.p.user, Role: "member", OpenedAt: h.OpenedAt, Generation: &w.gen,
		Version: h.Version, Strands: 1, Numbers: 1, Grants: 1, SavedKeys: 1}
	if *h.User != w.p.user || *h.Generation != w.gen || *h.Version != 1 {
		t.Fatalf("the hold: %+v", h)
	}
	h.User, h.Generation = want.User, want.Generation
	if h != want {
		t.Fatalf("the hold\n%+v\nwant\n%+v", h, want)
	}
	if len(r.Losses) != 1 || r.Losses[0].Hold != h.ID || r.Losses[0].User != w.p.user || r.Losses[0].Workspace != w.team ||
		!slices.Equal(r.Losses[0].Relinks, []uuid.UUID{w.device}) || len(r.Ended) != 1 || r.Ended[0].ID != conn.String() || r.Held != "" {
		t.Fatalf("the caller is told %+v, ended %+v, held %q", r.Losses, r.Ended, r.Held)
	}
	if _, _, err := users.ActiveSession(ctx, token); err == nil {
		t.Fatal("the session still answers")
	}
	if _, _, err := users.ConnectionAccess(ctx, w.team, w.p.user, session.ID); err == nil {
		t.Fatal("an open socket still answers")
	}
	if !w.revoked(t, "api_keys", key) || !w.revoked(t, "mcp_connections", conn) {
		t.Fatal("a key or an assistant still works")
	}
	if got := w.saved(t, w.team, w.p); !slices.Equal(got, []uuid.UUID{item}) {
		t.Fatalf("the saved AI keys: %v", got)
	}
	if n := w.count(t, w.team, `SELECT count(*) FROM invites WHERE created_by = $1 AND revoked_at IS NULL AND expires_at > clock_timestamp()`, w.p.user); n != 0 {
		t.Fatal("their invitation still works")
	}
	if left := w.live(t, w.p); len(left) != 0 {
		t.Fatalf("live rows left: %v", left)
	}
}

// saved are the saved AI keys p has in tenant with an envelope, oldest
// first; one ended has none.
func (w *applyWorld) saved(t *testing.T, tenant uuid.UUID, p applyPerson) []uuid.UUID {
	t.Helper()
	var ids []uuid.UUID
	w.in(t, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(context.Background(), `SELECT id FROM ai_keychain WHERE user_id = $1 AND deleted_at IS NULL AND envelope <> '\x' ORDER BY created_at`, p.user)
		if err != nil {
			return err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	if n := w.count(t, tenant, `SELECT count(*) FROM ai_keychain WHERE user_id = $1 AND (deleted_at IS NULL) <> (envelope <> '\x')`, p.user); n != 0 {
		t.Fatalf("%d saved AI keys half ended", n)
	}
	return ids
}

// A held removal keeps the person's saved AI keys, which Wappie cannot
// remake, and ends the connection that used one. They are back with the
// person, and go when the hold ends for good.
func TestHoldKeepsSavedKeys(t *testing.T) {
	for name, c := range map[string]struct {
		grants bool
		end    func(*testing.T, *heldWorld, store.Hold) store.HoldEnded
		as     store.HoldEnd
	}{
		"listed again": {true, func(t *testing.T, w *heldWorld, h store.Hold) store.HoldEnded {
			w.lists(t, w.p, "member")
			if r := w.apply(t, w.p); r.Counts.Returned != 1 {
				t.Fatalf("the return: %v", kinds(r))
			}
			holds, err := w.c.Holds(context.Background(), false)
			if err != nil || len(holds) != 1 {
				t.Fatalf("the holds: %+v %v", holds, err)
			}
			return store.HoldEnded{Hold: holds[0]}
		}, store.HoldReturned},
		"listed again, ended by the recheck": {true, func(t *testing.T, w *heldWorld, h store.Hold) store.HoldEnded {
			w.lists(t, w.p, "member")
			return w.recheck(t).Ended[0]
		}, store.HoldReturned},
		"lifted": {true, func(t *testing.T, w *heldWorld, h store.Hold) store.HoldEnded {
			w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
			e, err := w.c.LiftHold(context.Background(), h.ID, "ana")
			if err != nil {
				t.Fatal(err)
			}
			return e
		}, store.HoldReturned},
		"released": {true, func(t *testing.T, w *heldWorld, h store.Hold) store.HoldEnded {
			w.answers(t, w.p)
			e, err := w.c.ReleaseHold(context.Background(), h.ID, "ana", 1)
			if err != nil {
				t.Fatal(err)
			}
			return e
		}, store.HoldReleased},
		"gone": {false, func(t *testing.T, w *heldWorld, h store.Hold) store.HoldEnded {
			return w.recheck(t).Ended[0]
		}, store.HoldGone},
	} {
		t.Run(name, func(t *testing.T) {
			w := newHeldWorld(t)
			past := w.at(t, "-1 hour")
			p := w.p
			if !c.grants {
				p = w.person(t)
				w.join(t, w.team, applyMember{p.user, "member", ""})
			}
			item, theirs := w.keychain(t, w.team, p.user, past), w.keychain(t, w.team, w.owner.user, past)
			conn := w.aiConnection(t, w.team, p.user, item, past)
			w.settle(t, "unconfirmed")
			h, r := w.removed(t, p)
			if a := action(t, r, store.ApplyMemberLost); a.Lost.Keychain != 0 || a.Lost.Connections != 1 || h.SavedKeys != 1 {
				t.Fatalf("the removal: %+v, the hold %+v", a, h)
			}
			if !w.revoked(t, "mcp_connections", conn) || !w.revoked(t, "api_keys", w.connectionKey(t, conn)) {
				t.Fatal("the connection that used it still works")
			}
			if got := w.saved(t, w.team, p); !slices.Equal(got, []uuid.UUID{item}) {
				t.Fatalf("held, the saved AI keys: %v", got)
			}
			w.settle(t, "")
			e := c.end(t, w, h)
			want, ended := []uuid.UUID{item}, int64(0)
			if c.as != store.HoldReturned {
				want, ended = nil, 1
			}
			if got := w.saved(t, w.team, p); e.Hold.ClosedAs != c.as || !slices.Equal(got, want) || e.SavedKeys != ended {
				t.Fatalf("ended as %s with %d emptied, the saved AI keys: %v, want %v", e.Hold.ClosedAs, e.SavedKeys, got, want)
			}
			if got := w.saved(t, w.team, w.owner); !slices.Equal(got, []uuid.UUID{theirs}) {
				t.Fatalf("another person's: %v", got)
			}
		})
	}
}

// A recovery while the person is held, or of the document that removes them,
// ends the saved AI keys it names when they are back, whoever brings them
// back; one made after it stays.
func TestHeldSavedKeysMeetARecovery(t *testing.T) {
	for _, together := range []bool{true, false} {
		for name, back := range map[string]func(*testing.T, *heldWorld, store.Hold, *time.Time){
			"the document": func(t *testing.T, w *heldWorld, _ store.Hold, at *time.Time) {
				w.put(t, w.p, docSpec{creds: at, teams: []docTeam{{id: w.team, role: "member"}}})
				if a := action(t, w.apply(t, w.p), store.ApplyCredentialsStopped); a.Lost != (store.LossCounts{Keychain: 1}) {
					t.Fatalf("the return: %+v", a)
				}
			},
			"the recheck": func(t *testing.T, w *heldWorld, _ store.Hold, at *time.Time) {
				w.put(t, w.p, docSpec{creds: at, teams: []docTeam{{id: w.team, role: "member"}}})
				if r := w.recheck(t); len(r.Ended) != 1 || r.Ended[0].SavedKeys != 1 {
					t.Fatalf("the recheck: %+v", r)
				}
			},
			"a lift": func(t *testing.T, w *heldWorld, h store.Hold, _ *time.Time) {
				w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
				if e, err := w.c.LiftHold(context.Background(), h.ID, "ana"); err != nil || e.SavedKeys != 1 {
					t.Fatalf("the lift: %+v %v", e, err)
				}
			},
			// The later recovery is not applied at observe: the one applied
			// still ends what is from before it.
			"a lift, a later recovery stored": func(t *testing.T, w *heldWorld, h store.Hold, _ *time.Time) {
				w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
				later := w.at(t, "-1 minute")
				w.put(t, w.p, docSpec{creds: &later})
				if e, err := w.c.LiftHold(context.Background(), h.ID, "ana"); err != nil || e.SavedKeys != 1 {
					t.Fatalf("the lift: %+v %v", e, err)
				}
			},
		} {
			t.Run(fmt.Sprintf("%s, together %v", name, together), func(t *testing.T) {
				w := newHeldWorld(t)
				at := w.at(t, "-1 hour")
				w.keychain(t, w.team, w.p.user, w.at(t, "-3 hours"))
				fresh := w.keychain(t, w.team, w.p.user, w.at(t, "-30 minutes"))
				if !together {
					w.removed(t, w.p)
				}
				w.put(t, w.p, docSpec{creds: &at})
				w.apply(t, w.p)
				open := w.open(t)
				if len(open) != 1 {
					t.Fatalf("the holds: %+v", open)
				}
				back(t, w, open[0], &at)
				if role, _ := w.membership(t, w.team, w.p.user); role != "member" {
					t.Fatalf("back as %q", role)
				}
				if got := w.saved(t, w.team, w.p); !slices.Equal(got, []uuid.UUID{fresh}) {
					t.Fatalf("the saved AI keys: %v, want %v", got, fresh)
				}
			})
		}
	}
}

// A closed account's saved AI keys go though its removal is held, one held
// before the closing too, and the hold keeps every envelope. In a generation
// that is not settled they wait for it. Their own workspace's stay, and so
// does everybody else's. A closing taken back brings none again.
func TestHoldOfAClosedAccount(t *testing.T) {
	for _, before := range []bool{false, true} {
		for _, settled := range []bool{true, false} {
			t.Run(fmt.Sprintf("held before %v, settled %v", before, settled), func(t *testing.T) {
				w := newHeldWorld(t)
				past := w.at(t, "-1 hour")
				item, theirs, own := w.keychain(t, w.team, w.p.user, past), w.keychain(t, w.team, w.owner.user, past), w.keychain(t, w.p.personal, w.p.user, past)
				conn := w.aiConnection(t, w.team, w.p.user, item, past)
				envelopes := w.live(t, w.p)
				if before {
					w.removed(t, w.p)
				}
				if !settled {
					w.settle(t, "unread")
				}
				w.put(t, w.p, docSpec{status: "closed", disabled: &past})
				r := w.apply(t, w.p)
				open := w.open(t)
				if len(open) != 1 {
					t.Fatalf("the holds: %+v", open)
				}
				h := open[0]
				now, late := []uuid.UUID(nil), int64(0)
				if before || !settled {
					now, late = []uuid.UUID{item}, 1
				}
				if !before {
					if a := action(t, r, store.ApplyMemberLost); a.Hold != h.ID || a.Lost.Keychain != 1-late {
						t.Fatalf("the removal: %+v", a)
					}
				}
				if got := w.saved(t, w.team, w.p); !slices.Equal(got, now) {
					t.Fatalf("after the closing, the saved AI keys: %v, want %v", got, now)
				}
				if !settled {
					if r := w.recheck(t); r.Open != 1 || len(r.Emptied) != 0 || !slices.Equal(w.saved(t, w.team, w.p), now) {
						t.Fatalf("not settled, the recheck: %+v", r)
					}
					w.settle(t, "")
				}
				re := w.recheck(t)
				if re.Open != 1 || len(re.Ended) != 0 || len(re.Emptied) != int(late) || late == 1 && re.Emptied[0].Lost.Keychain != 1 {
					t.Fatalf("the recheck: %+v", re)
				}
				if again := w.recheck(t); len(again.Emptied) != 0 || again.Open != 1 {
					t.Fatalf("a second recheck: %+v", again)
				}
				if got := w.saved(t, w.team, w.p); len(got) != 0 || !w.revoked(t, "mcp_connections", conn) {
					t.Fatalf("the saved AI keys: %v", got)
				}
				if got := w.kept(t, h); !slices.Equal(got, envelopes) {
					t.Fatalf("the hold keeps\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(envelopes, "\n"))
				}
				if got := w.saved(t, w.team, w.owner); !slices.Equal(got, []uuid.UUID{theirs}) {
					t.Fatalf("another person's: %v", got)
				}
				if got := w.saved(t, w.p.personal, w.p); !slices.Equal(got, []uuid.UUID{own}) {
					t.Fatalf("their own workspace's: %v", got)
				}
				w.put(t, w.p, docSpec{disabled: &past, teams: []docTeam{{id: w.team, role: "member"}}})
				w.apply(t, w.p)
				if got := w.live(t, w.p); !slices.Equal(got, envelopes) || len(w.saved(t, w.team, w.p)) != 0 {
					t.Fatalf("back with %v", got)
				}
			})
		}
	}
}

// A closing an operator cancelled takes none of the person's saved AI keys,
// though the document goes on saying closed and the generation settles only
// afterwards: the hold stays, one that keeps no number's key too.
func TestHoldOfACancelledClosing(t *testing.T) {
	for _, keeps := range []bool{true, false} {
		t.Run(fmt.Sprintf("keeps a number's key %v", keeps), func(t *testing.T) {
			w := newHeldWorld(t)
			past := w.at(t, "-1 hour")
			item := w.keychain(t, w.team, w.p.user, past)
			if !keeps {
				w.in(t, w.team, func(tx pgx.Tx) error {
					_, err := tx.Exec(context.Background(), `DELETE FROM device_key_grants WHERE user_id = $1`, w.p.user)
					return err
				})
			}
			w.settle(t, "unread")
			w.put(t, w.p, docSpec{status: "closed", disabled: &past})
			w.apply(t, w.p)
			if open := w.open(t); len(open) != 1 {
				t.Fatalf("the holds: %+v", open)
			}
			w.exec(t, `UPDATE contract_closings SET canceled_at = clock_timestamp(), canceled_by = 'Operador'`)
			w.settle(t, "")
			for _, a := range w.plan(t).Actions {
				if a.Kind == store.ApplyHoldSavedKeys || a.Kind == store.ApplyHoldGone {
					t.Fatalf("the plan: %+v", a)
				}
			}
			if r := w.recheck(t); r.Open != 1 || len(r.Ended) != 0 || len(r.Emptied) != 0 {
				t.Fatalf("the recheck: %+v", r)
			}
			if got := w.saved(t, w.team, w.p); !slices.Equal(got, []uuid.UUID{item}) {
				t.Fatalf("the saved AI keys: %v, want %v", got, item)
			}
			// Not cancelled, they go.
			w.exec(t, `UPDATE contract_closings SET canceled_at = NULL, canceled_by = NULL`)
			if r := w.recheck(t); len(r.Ended)+len(r.Emptied) != 1 || len(w.saved(t, w.team, w.p)) != 0 {
				t.Fatalf("the recheck with the closing open: %+v", r)
			}
		})
	}
}

// Every envelope and flag of the person in the workspace is sealed aside,
// byte for byte: each epoch, a deleted number's, a number others read too,
// and flags with no key; none of another workspace, and nobody else's.
func TestHoldKeepsEveryEnvelope(t *testing.T) {
	w := newHeldWorld(t)
	w.epoch(t, w.team, w.device, 2)
	w.grant(t, w.team, w.device, w.p.user, 2)
	shared, deleted, flagsOnly := w.number(t, w.team), w.number(t, w.team), w.number(t, w.team)
	for _, d := range []uuid.UUID{shared, deleted} {
		w.reads(t, w.team, d, w.p.user)
	}
	w.reads(t, w.team, shared, w.owner.user)
	w.flags(t, w.team, shared, w.p.user, true, true, false)
	w.flags(t, w.team, flagsOnly, w.p.user, false, false, true)
	w.deleteNumber(t, w.team, deleted)
	elsewhere := w.number(t, w.p.personal)
	w.reads(t, w.p.personal, elsewhere, w.p.user)

	before, owner := w.live(t, w.p), w.live(t, w.owner)
	if len(before) != 8 {
		t.Fatalf("the rows before: %v", before)
	}
	h, _ := w.removed(t, w.p)
	if got := w.kept(t, h); !slices.Equal(got, before) {
		t.Fatalf("kept\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(before, "\n"))
	}
	// The two numbers only they read: the live one and the deleted one.
	if h.Numbers != 4 || h.Grants != 4 || h.Strands != 2 || h.Covered {
		t.Fatalf("the hold: %+v", h)
	}
	if got := w.live(t, w.owner); !slices.Equal(got, owner) {
		t.Fatalf("the owner's rows moved: %v", got)
	}
	if got := w.sealed(t, w.p.personal, "live", w.p.user); len(got) != 2 {
		t.Fatalf("the personal number's rows: %v", got)
	}
}

// The snapshot of a held person's number says what is so: they are no
// reader, holder or backup of it, and it goes on capturing until the
// release, which stops it for no reader.
func TestHoldIsNowhereInTheSnapshot(t *testing.T) {
	w := newHeldWorld(t)
	ctx := context.Background()
	w.flags(t, w.team, w.device, w.owner.user, false, false, true)
	item := func() store.ContractSnapshotItem {
		t.Helper()
		s, err := w.c.Snapshot(ctx, w.team)
		if err != nil || len(s.Items) != 1 {
			t.Fatalf("the snapshot: %+v %v", s.Items, err)
		}
		return s.Items[0]
	}
	names := func(i store.ContractSnapshotItem) (people, holding []uuid.UUID) {
		for _, p := range i.People {
			people = append(people, p.Sub)
			if p.HoldsKey {
				holding = append(holding, p.Sub)
			}
		}
		return people, holding
	}
	before := item()
	if people, holding := names(before); !sameSubs(people, w.owner.sub, w.p.sub) || !sameSubs(holding, w.p.sub) || !sameSubs(before.Protected, w.p.sub) {
		t.Fatalf("before: %+v", before)
	}
	h, _ := w.removed(t, w.p)
	held := func(step, state, reason string) {
		t.Helper()
		i := item()
		if people, holding := names(i); !sameSubs(people, w.owner.sub) || len(holding) != 0 || len(i.Protected) != 0 || i.OtherBackups != 0 ||
			i.State != state || i.Reason != reason {
			t.Fatalf("%s: %+v", step, i)
		}
	}
	held("held", store.SnapshotActive, "")
	w.answers(t, w.p)
	if _, err := w.c.ReleaseHold(ctx, h.ID, "ana", 1); err != nil {
		t.Fatal(err)
	}
	held("released", store.SnapshotSyncPaused, store.SnapshotNoReader)
}

// The held tables have one reader beside the data check: every other Go
// file that is not a test names neither.
func TestHoldTablesHaveOneReader(t *testing.T) {
	seen := false
	for _, root := range []string{"../../cmd", "../../internal"} {
		files, err := goFiles(root)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range files {
			src, err := os.ReadFile(path) //nolint:gosec // the repository's own files
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasSuffix(path, "_test.go") || !strings.Contains(string(src), "contract_held_") {
				continue
			}
			if path == "../../internal/store/contract_holds.go" {
				seen = true
			} else if !strings.HasPrefix(path, "../../internal/datacheck/") {
				t.Errorf("%s names a held table", path)
			}
		}
	}
	if !seen {
		t.Fatal("the scan did not find contract_holds.go")
	}
}

// A service account's key is no person's: with the owner alone able to
// read beside it, the owner's own removal is held for it, and another
// member's, which strands nothing, is not.
func TestHoldOwnerPlusService(t *testing.T) {
	w := newHeldWorld(t)
	svc := w.service(t, w.team, w.owner.user, w.at(t, "-1 hour"))
	shared := w.number(t, w.team)
	for _, u := range []uuid.UUID{w.owner.user, svc} {
		w.reads(t, w.team, shared, u)
	}
	plain := w.person(t)
	w.join(t, w.team, applyMember{plain.user, "member", ""})
	w.reads(t, w.team, shared, plain.user)
	w.lists(t, plain, "")
	if r := w.apply(t, plain); r.Counts.Lost != 1 || r.Counts.Held != 0 || len(w.open(t)) != 0 {
		t.Fatalf("a member with the owner beside them: %v", kinds(r))
	}
	if h, _ := w.removed(t, w.owner); h.Strands != 1 || !h.LastOwner || h.Reasons() != "last_owner,strands" {
		t.Fatalf("the owner beside a service account: %+v", h)
	}
}

// Two service accounts with the key are no backup of the person.
func TestHoldTwoServicesAreNoBackup(t *testing.T) {
	w := newHeldWorld(t)
	for range 2 {
		w.reads(t, w.team, w.device, w.service(t, w.team, w.owner.user, w.at(t, "-1 hour")))
	}
	h, _ := w.removed(t, w.p)
	if h.Strands != 1 {
		t.Fatalf("the hold: %+v", h)
	}
	// Nor does a release stop a number a service account still reads.
	w.answers(t, w.p)
	ended, err := w.c.ReleaseHold(context.Background(), h.ID, "ana", 1)
	if err != nil || len(ended.Paused) != 0 {
		t.Fatalf("the release: %+v %v", ended, err)
	}
}

// A membership that is not active still holds keys: its loss is checked
// as any other.
func TestHoldDisabledMemberIsChecked(t *testing.T) {
	w := newHeldWorld(t)
	w.in(t, w.team, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE workspace_memberships SET status = 'disabled' WHERE user_id = $1`, w.p.user)
		return err
	})
	if h, _ := w.removed(t, w.p); h.Strands != 1 || h.Grants != 1 {
		t.Fatalf("the hold: %+v", h)
	}
}

// The last owner's removal is held with no number at stake, and so is
// neither one's while another active owner stays, nor a member's.
func TestHoldLastOwner(t *testing.T) {
	w := newApplyWorld(t)
	a, b, p := w.person(t), w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{a.user, "owner", ""}, applyMember{b.user, "owner", ""}, applyMember{p.user, "member", ""})
	w.put(t, a, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	for _, one := range []applyPerson{p, b} {
		w.put(t, one, docSpec{})
		if r := w.apply(t, one); r.Counts.Lost != 1 || r.Counts.Held != 0 {
			t.Fatalf("a removal beside an owner: %v", kinds(r))
		}
	}
	w.put(t, a, docSpec{})
	if r := w.apply(t, a); r.Counts.Held != 1 {
		t.Fatalf("the last owner: %v", kinds(r))
	}
	holds, err := w.c.Holds(context.Background(), true)
	if err != nil || len(holds) != 1 || !holds[0].LastOwner || holds[0].Strands != 0 || holds[0].Role != "owner" || holds[0].Grants != 0 {
		t.Fatalf("the hold: %+v %v", holds, err)
	}
	// The pass never ends it by itself, though it keeps no key.
	if r, err := w.c.RecheckHolds(context.Background(), 10); err != nil || len(r.Ended) != 0 || r.Open != 1 {
		t.Fatalf("the recheck: %+v %v", r, err)
	}
}

// While the generation is not settled every removal is held, one of a
// person with no key too.
func TestHoldUnsettledHoldsEveryRemoval(t *testing.T) {
	for _, how := range []string{"unconfirmed", "unread"} {
		t.Run(how, func(t *testing.T) {
			w := newHeldWorld(t)
			w.reads(t, w.team, w.device, w.owner.user)
			plain := w.person(t)
			w.join(t, w.team, applyMember{plain.user, "member", ""})
			w.settle(t, how)
			for p, grants := range map[applyPerson]int{w.p: 1, plain: 0} {
				if h, _ := w.removed(t, p); !h.Unsettled || h.LastOwner || h.Strands != 0 || h.Grants != grants || h.Reasons() != "unsettled" {
					t.Fatalf("the hold: %+v", h)
				}
			}
		})
	}
}

// The reading of the dry run ends an unsettled hold that keeps no key, and
// no other: a row that says another person has the key proves nothing.
func TestReadingEndsOnlyEmptyHolds(t *testing.T) {
	w := newHeldWorld(t)
	w.reads(t, w.team, w.device, w.owner.user)
	plain := w.person(t)
	w.join(t, w.team, applyMember{plain.user, "member", ""})
	w.flags(t, w.team, w.device, plain.user, false, false, true)
	w.settle(t, "unread")
	keyed, _ := w.removed(t, w.p)
	empty, _ := w.removed(t, plain)
	if r := w.recheck(t); len(r.Ended) != 0 || r.Open != 2 {
		t.Fatalf("before the reading: %+v", r)
	}
	kept := w.kept(t, keyed)
	w.settle(t, "")
	r := w.recheck(t)
	if len(r.Ended) != 1 || r.Open != 1 || r.Ended[0].Hold.ID != empty.ID || r.Ended[0].Hold.ClosedAs != store.HoldGone || r.Ended[0].Hold.ClosedBy != "" {
		t.Fatalf("after the reading: %+v", r)
	}
	if left := w.kept(t, empty); len(left) != 0 {
		t.Fatalf("an ended hold keeps %v", left)
	}
	open := w.open(t)
	if len(open) != 1 || open[0].ID != keyed.ID || !open[0].Covered || !slices.Equal(w.kept(t, keyed), kept) {
		t.Fatalf("the hold with a key: %+v", open)
	}
}

// A held person listed again in a generation that is not settled stays
// out, with nothing given back, and is back whole after the reading.
func TestUnsettledReturnWaits(t *testing.T) {
	for _, how := range []string{"unconfirmed", "unread"} {
		t.Run(how, func(t *testing.T) {
			w := newHeldWorld(t)
			before := w.live(t, w.p)
			h, _ := w.removed(t, w.p)
			w.settle(t, how)
			w.lists(t, w.p, "member")
			r := w.apply(t, w.p)
			if r.Held != store.HeldReturnUnsettled || r.Changed() {
				t.Fatalf("the apply: %v held %q", kinds(r), r.Held)
			}
			if rr := w.recheck(t); len(rr.Ended) != 0 {
				t.Fatalf("the recheck: %+v", rr)
			}
			if role, _ := w.membership(t, w.team, w.p.user); role != "" || len(w.live(t, w.p)) != 0 || !slices.Equal(w.kept(t, h), before) {
				t.Fatalf("an unsettled return: %q", role)
			}
			w.settle(t, "")
			if r := w.apply(t, w.p); r.Held != "" || r.Counts.Returned != 1 {
				t.Fatalf("after the reading: %v held %q", kinds(r), r.Held)
			}
			if role, _ := w.membership(t, w.team, w.p.user); role != "member" || !slices.Equal(w.live(t, w.p), before) {
				t.Fatalf("the return: %q %v", role, w.live(t, w.p))
			}
		})
	}
	// Somebody with no hold joins in any generation.
	w := newHeldWorld(t)
	w.settle(t, "unconfirmed")
	q := w.person(t)
	w.lists(t, q, "admin")
	if r := w.apply(t, q); r.Counts.Added != 1 || r.Held != "" {
		t.Fatalf("a plain membership: %v held %q", kinds(r), r.Held)
	}
}

// One stranded event for each number the removal leaves with nobody, live
// or deleted, by the app, about the person, with the readers just before;
// it comes with the removal, between the workspace's earlier and later
// events, and no cause: the pass after sends none.
func TestStrandedOnceAtTheRemoval(t *testing.T) {
	w := newHeldWorld(t)
	deleted, shared := w.number(t, w.team), w.number(t, w.team)
	w.reads(t, w.team, deleted, w.p.user)
	w.reads(t, w.team, shared, w.p.user)
	w.reads(t, w.team, shared, w.owner.user)
	w.deleteNumber(t, w.team, deleted)
	h, _ := w.removed(t, w.p)
	w.apply(t, w.p)
	w.recheck(t)
	for _, d := range []uuid.UUID{w.device, deleted} {
		rows := eventsOf(t, w.pool, w.team, d, "stranded")
		if len(rows) != 1 {
			t.Fatalf("%d events of %s", len(rows), d)
		}
		e := rows[0]
		if e.ActorKind != "app" || e.ActorSub != nil || e.ActorUserID != nil || e.DedupeKey != "stranded:"+d.String()+":"+h.ID.String() ||
			!sameSubs(e.ReaderSubs, w.p.sub) || !sameSubs(e.ReaderUserIDs, w.p.user) || e.Label == nil {
			t.Fatalf("the event: %+v", e)
		}
		if n := w.count(t, w.team, `SELECT count(*) FROM item_events WHERE item_id = $1 AND type = 'stranded' AND person_sub = $2 AND cause IS NULL`,
			d, w.p.sub); n != 1 {
			t.Fatal("the event's person or cause")
		}
	}
	if rows := eventsOf(t, w.pool, w.team, shared, "stranded"); len(rows) != 0 {
		t.Fatalf("a number the owner reads: %+v", rows)
	}
}

// The event takes its place in the workspace's order when the removal
// commits: after what came before it, before what comes after.
func TestStrandedKeepsItsPlace(t *testing.T) {
	w := newHeldWorld(t)
	ctx := context.Background()
	devices := store.NewDevices(w.pool)
	other := w.number(t, w.team)
	w.reads(t, w.team, other, w.owner.user)
	deleteOther := func() {
		t.Helper()
		if _, err := devices.Quarantine(ctx, w.team, w.owner.user, other, nil); err != nil {
			t.Fatal(err)
		}
	}
	deleteOther()
	w.removed(t, w.p)
	if _, err := devices.Recover(ctx, w.team, w.owner.user, other); err != nil {
		t.Fatal(err)
	}
	var order []string
	w.in(t, w.team, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT type FROM item_events ORDER BY seq`)
		if err != nil {
			return err
		}
		order, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	i := slices.Index(order, "stranded")
	if i <= 0 || i == len(order)-1 || order[i-1] != "deleted" || order[i+1] != "recovered" {
		t.Fatalf("the order: %v", order)
	}
}

// A hold's end sends nothing: a return, a lift, a release and a purge
// write no event and no notice of it.
func TestHoldEndSendsNothing(t *testing.T) {
	for name, end := range map[string]func(*testing.T, *heldWorld, store.Hold){
		"return": func(t *testing.T, w *heldWorld, _ store.Hold) { w.lists(t, w.p, "member"); w.apply(t, w.p) },
		"recheck": func(t *testing.T, w *heldWorld, _ store.Hold) {
			w.lists(t, w.p, "member")
			if r := w.recheck(t); len(r.Ended) != 1 || r.Ended[0].Hold.ClosedAs != store.HoldReturned || r.Ended[0].Restored != 1 {
				t.Fatalf("the recheck: %+v", r)
			}
		},
		"lift": func(t *testing.T, w *heldWorld, h store.Hold) {
			w.lists(t, w.p, "member")
			if _, err := w.c.LiftHold(context.Background(), h.ID, "ana"); err != nil {
				t.Fatal(err)
			}
		},
		"release": func(t *testing.T, w *heldWorld, h store.Hold) {
			w.answers(t, w.p)
			if _, err := w.c.ReleaseHold(context.Background(), h.ID, "ana", 1); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newHeldWorld(t)
			h, _ := w.removed(t, w.p)
			events, notices := w.events(t), w.count(t, w.team, `SELECT count(*) FROM device_notices`)
			end(t, w, h)
			if len(w.open(t)) != 0 {
				t.Fatal("the hold did not end")
			}
			if n := w.events(t); n != events || events != 1 {
				t.Fatalf("%d events, was %d", n, events)
			}
			if n := w.count(t, w.team, `SELECT count(*) FROM device_notices`); n != notices {
				t.Fatalf("%d notices, was %d", n, notices)
			}
		})
	}
}

// The other active owners are told of a deleted number, until its purge,
// by nobody's name; a live one's event is what tells them.
func TestLiveStrandRaisesNoNotice(t *testing.T) {
	w := newHeldWorld(t)
	second, away := w.person(t), w.person(t)
	w.join(t, w.team, applyMember{second.user, "owner", ""}, applyMember{away.user, "owner", "disabled"})
	deleted := w.number(t, w.team)
	w.reads(t, w.team, deleted, w.p.user)
	w.deleteNumber(t, w.team, deleted)
	w.removed(t, w.p)
	if n := w.count(t, w.team, `SELECT count(*) FROM device_notices WHERE device_id = $1`, w.device); n != 0 {
		t.Fatalf("%d notices of a live number", n)
	}
	var told []uuid.UUID
	w.in(t, w.team, func(tx pgx.Tx) error {
		rows, err := tx.Query(context.Background(), `SELECT n.user_id FROM device_notices n JOIN devices d ON d.id = n.device_id
			WHERE n.device_id = $1 AND n.kind = 'number_stranded' AND n.raised_by IS NULL AND n.raised_by_kind = 'app' AND n.until = d.purge_after`, deleted)
		if err != nil {
			return err
		}
		told, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	if !sameSubs(told, w.owner.user, second.user) {
		t.Fatalf("told: %v", told)
	}
}

// A hold with no number at stake sends nothing.
func TestHoldWithoutStrandSendsNothing(t *testing.T) {
	w := newHeldWorld(t)
	w.reads(t, w.team, w.device, w.owner.user)
	w.settle(t, "unread")
	w.removed(t, w.p)
	last := w.applyWorld.team(t, "Suporte", applyMember{w.p.user, "owner", ""})
	w.put(t, w.owner, docSpec{teams: []docTeam{{id: w.team, role: "owner"}, {id: last, role: "member"}}})
	w.settle(t, "")
	w.lists(t, w.p, "")
	if r := w.apply(t, w.p); r.Counts.Held != 1 {
		t.Fatalf("the last owner: %v", kinds(r))
	}
	if n := w.events(t) + w.count(t, last, `SELECT count(*) FROM item_events`); n != 0 {
		t.Fatalf("%d events", n)
	}
}

// Back with the document's role, the person has exactly what they had:
// every envelope byte for byte, a read-only number still read-only, a
// number deleted meanwhile, and no session, key or assistant.
func TestHoldReturned(t *testing.T) {
	w := newHeldWorld(t)
	flagsOnly := w.number(t, w.team)
	w.flags(t, w.team, flagsOnly, w.p.user, false, false, true)
	past := w.at(t, "-1 hour")
	key, session := w.key(t, w.team, w.p.user, uuid.Nil, past), w.session(t, w.p.user, w.team, past, uuid.Nil)
	before := w.live(t, w.p)
	h, _ := w.removed(t, w.p)
	w.deleteNumber(t, w.team, w.device)
	w.lists(t, w.p, "admin")
	r := w.apply(t, w.p)
	if !slices.Equal(kinds(r), []string{store.ApplyMemberAdded, store.ApplyHoldReturned}) || r.Actions[1].Hold != h.ID || r.Actions[1].Count != 1 {
		t.Fatalf("the return: %+v", r.Actions)
	}
	if role, status := w.membership(t, w.team, w.p.user); role != "admin" || status != "active" {
		t.Fatalf("the membership: %s %s", role, status)
	}
	if got := w.live(t, w.p); !slices.Equal(got, before) {
		t.Fatalf("back\n%v\nwant\n%v", got, before)
	}
	if !w.revoked(t, "api_keys", key) || !w.revoked(t, "sessions", session) {
		t.Fatal("a key or a session came back")
	}
	holds, err := w.c.Holds(context.Background(), false)
	if err != nil || len(holds) != 1 || holds[0].ClosedAs != store.HoldReturned || holds[0].ClosedBy != "" || holds[0].ClosedAt == nil {
		t.Fatalf("the hold: %+v %v", holds, err)
	}
	if left := w.kept(t, h); len(left) != 0 {
		t.Fatalf("still sealed: %v", left)
	}
}

// Another person's rows for every epoch prove nothing: random bytes under
// their name end no hold and delete no envelope, in the pass, the recheck
// and the housekeeping.
func TestGrantOfRandomBytesDestroysNothing(t *testing.T) {
	w := newHeldWorld(t)
	h, _ := w.removed(t, w.p)
	kept := w.kept(t, h)
	w.reads(t, w.team, w.device, w.owner.user)
	w.apply(t, w.p)
	w.apply(t, w.owner)
	w.recheck(t)
	if _, _, err := store.Housekeeping(context.Background(), w.pool, 0); err != nil {
		t.Fatal(err)
	}
	open := w.open(t)
	if len(open) != 1 || !open[0].Covered || !slices.Equal(w.kept(t, h), kept) {
		t.Fatalf("the hold: %+v", open)
	}
}

// Ten passes with no change end nothing, lose nothing and write nothing.
func TestHoldSurvivesPasses(t *testing.T) {
	w := newHeldWorld(t)
	w.apply(t, w.owner)
	w.removed(t, w.p)
	sum := w.checksum(t)
	for range 10 {
		w.apply(t, w.p)
		w.apply(t, w.owner)
		if r := w.recheck(t); r.Open != 1 || len(r.Ended) != 0 {
			t.Fatalf("the recheck: %+v", r)
		}
	}
	if stable(w.checksum(t)) != stable(sum) {
		t.Fatal("a pass wrote")
	}
}

// A held key goes with its number, and a hold left with none ends by
// itself, by nobody's hand.
func TestHoldPurged(t *testing.T) {
	w := newHeldWorld(t)
	ctx := context.Background()
	h, _ := w.removed(t, w.p)
	w.deleteNumber(t, w.team, w.device)
	if res, err := store.PurgeDevice(ctx, w.pool, w.team, w.device, nil, store.PurgeOptions{Now: true}); err != nil || !res.Final {
		t.Fatalf("the purge: %+v %v", res, err)
	}
	if left := w.kept(t, h); len(left) != 0 {
		t.Fatalf("an envelope outlived its number: %v", left)
	}
	events := w.events(t)
	r := w.recheck(t)
	if len(r.Ended) != 1 || r.Open != 0 || r.Ended[0].Hold.ClosedAs != store.HoldGone {
		t.Fatalf("the recheck: %+v", r)
	}
	if n := w.events(t); n != events {
		t.Fatalf("the end sent %d events", n-events)
	}
}

// Removed, back and removed again is two holds and two events.
func TestHoldSecondRemoval(t *testing.T) {
	w := newHeldWorld(t)
	before := w.live(t, w.p)
	first, _ := w.removed(t, w.p)
	w.lists(t, w.p, "member")
	w.apply(t, w.p)
	second, _ := w.removed(t, w.p)
	if first.ID == second.ID || !slices.Equal(w.kept(t, second), before) || len(w.kept(t, first)) != 0 {
		t.Fatalf("the holds: %+v %+v", first, second)
	}
	if rows := eventsOf(t, w.pool, w.team, w.device, "stranded"); len(rows) != 2 || rows[0].DedupeKey == rows[1].DedupeKey {
		t.Fatalf("the events: %+v", rows)
	}
}

// answers stores p's last document again as a new signed answer: what the
// operator asks for before a release.
func (w *applyWorld) answers(t *testing.T, p applyPerson) {
	t.Helper()
	d := w.last[p.sub]
	if out := storeDocs(t, w.c, store.ContractAnswer, d); out[0] != store.ContractDocKept {
		t.Fatalf("the answer again was %s", out[0])
	}
}

// A release needs a new answer of the platform that repeats the removal,
// in a generation that is settled: anything else is refused, and changes
// nothing.
func TestReleaseNeedsANewAnswer(t *testing.T) {
	for name, c := range map[string]struct {
		make func(*testing.T, *heldWorld)
		want error
	}{
		"the removal's own document": {func(*testing.T, *heldWorld) {}, store.ErrHoldNoAnswer},
		"a feed page": {func(t *testing.T, w *heldWorld) {
			d := w.last[w.p.sub]
			storeDocs(t, w.c, store.ContractFeed, d)
		}, store.ErrHoldNoAnswer},
		"a feed page after an answer that listed them": {func(t *testing.T, w *heldWorld) {
			w.lists(t, w.p, "member")
			w.ver[w.p.sub]++
			d := w.nextDoc(w.p, nil)
			if out := storeDocs(t, w.c, store.ContractFeed, d); out[0] != store.ContractDocStored {
				t.Fatalf("the page's document was %s", out[0])
			}
		}, store.ErrHoldNoAnswer},
		"an answer over 5 minutes old": {func(t *testing.T, w *heldWorld) {
			w.answers(t, w.p)
			w.exec(t, `UPDATE contract_holds SET opened_at = clock_timestamp() - interval '10 minutes'`)
			w.exec(t, `UPDATE contract_accounts SET answer_at = clock_timestamp() - interval '5 minutes 1 second'`)
		}, store.ErrHoldNoAnswer},
		"a lower version that lists them": {func(t *testing.T, w *heldWorld) {
			listed := w.last[w.p.sub]
			w.lists(t, w.p, "")
			listed.Workspaces = append(slices.Clone(listed.Workspaces), store.ContractDocWorkspace{ID: w.team, Kind: "team", Role: "member", Status: "open", WVersion: 1})
			storeDocs(t, w.c, store.ContractAnswer, listed)
		}, store.ErrHoldNoAnswer},
		"the same version with another content": {func(t *testing.T, w *heldWorld) {
			d := w.last[w.p.sub]
			d.Workspaces = append(slices.Clone(d.Workspaces), store.ContractDocWorkspace{ID: w.team, Kind: "team", Role: "member", Status: "open", WVersion: 1})
			storeDocs(t, w.c, store.ContractAnswer, d)
		}, store.ErrHoldNoAnswer},
		"listed again": {func(t *testing.T, w *heldWorld) { w.lists(t, w.p, "member") }, store.ErrHoldListed},
		"unconfirmed": {func(t *testing.T, w *heldWorld) {
			w.answers(t, w.p)
			w.settle(t, "unconfirmed")
		}, store.ErrHoldUnsettled},
		"unread at enforce": {func(t *testing.T, w *heldWorld) {
			w.answers(t, w.p)
			w.settle(t, "unread")
		}, store.ErrHoldUnsettled},
		"unconfirmed at observe": {func(t *testing.T, w *heldWorld) {
			w.answers(t, w.p)
			w.settle(t, "unconfirmed")
			w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
		}, store.ErrHoldUnsettled},
	} {
		t.Run(name, func(t *testing.T) {
			w := newHeldWorld(t)
			h, _ := w.removed(t, w.p)
			c.make(t, w)
			before := w.checksum(t)
			if _, err := w.c.ReleaseHold(context.Background(), h.ID, "ana", 1); !errors.Is(err, c.want) {
				t.Fatalf("the release: %v, want %v", err, c.want)
			}
			if w.checksum(t) != before {
				t.Fatal("a refused release wrote")
			}
		})
	}
	// At observe the reading is not asked: the operator still ends holds.
	w := newHeldWorld(t)
	h, _ := w.removed(t, w.p)
	w.settle(t, "unread")
	w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
	w.answers(t, w.p)
	if _, err := w.c.ReleaseHold(context.Background(), h.ID, "ana", 1); err != nil {
		t.Fatalf("at observe: %v", err)
	}
	if got := w.acts(t); !slices.Equal(got, []string{"hold_release observe ana"}) {
		t.Fatalf("the acts: %v", got)
	}
}

// The operator says how many numbers nobody will read any more, and any
// other count deletes nothing. A number another person has every key of, or
// another hold keeps, is not one; one with a single epoch missing is.
func TestReleaseNeedsTheRightCount(t *testing.T) {
	w := newHeldWorld(t)
	ctx := context.Background()
	q := w.person(t)
	w.join(t, w.team, applyMember{q.user, "member", ""})
	backed, half, twice := w.number(t, w.team), w.number(t, w.team), w.number(t, w.team)
	for _, d := range []uuid.UUID{backed, half, twice} {
		w.reads(t, w.team, d, w.p.user)
	}
	w.reads(t, w.team, backed, w.owner.user)
	w.epoch(t, w.team, half, 2)
	w.grant(t, w.team, half, w.p.user, 2)
	w.reads(t, w.team, half, w.owner.user)
	w.reads(t, w.team, twice, q.user)
	h, _ := w.removed(t, w.p)
	other, _ := w.removed(t, q)
	w.answers(t, w.p)
	numbers, err := w.c.HoldNumbers(ctx, h.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[uuid.UUID]store.HoldNumber{}
	for _, n := range numbers {
		got[n.ID] = n
	}
	if len(got) != 4 || !got[w.device].Unreadable || !got[half].Unreadable || got[backed].Unreadable || got[twice].Unreadable ||
		!slices.Equal(got[twice].AlsoIn, []uuid.UUID{other.ID}) || len(got[half].AlsoIn) != 0 {
		t.Fatalf("the numbers: %+v", numbers)
	}
	before := w.checksum(t)
	for _, n := range []int{0, 1, 3, 4} {
		if _, err := w.c.ReleaseHold(ctx, h.ID, "ana", n); !errors.Is(err, store.ErrHoldCount) || !strings.Contains(err.Error(), "2") {
			t.Fatalf("-unreadable %d: %v", n, err)
		}
	}
	if _, err := w.c.ReleaseHold(ctx, h.ID, "", 2); err == nil {
		t.Fatal("a release by nobody")
	}
	if w.checksum(t) != before {
		t.Fatal("a refused release wrote")
	}
	ended, err := w.c.ReleaseHold(ctx, h.ID, "ana", 2)
	if err != nil {
		t.Fatal(err)
	}
	if !sameSubs(ended.Paused, w.device, half) || !sameSubs(ended.StillHeld, twice) {
		t.Fatalf("paused %v, still held %v", ended.Paused, ended.StillHeld)
	}
	if _, err := w.c.ReleaseHold(ctx, h.ID, "ana", 2); !errors.Is(err, store.ErrHoldNotOpen) {
		t.Fatalf("a second release: %v", err)
	}
	if _, err := w.c.ReleaseHold(ctx, uuid.New(), "ana", 0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a hold that is not here: %v", err)
	}
}

// A release deletes its own hold's rows, every one, and no other's; it
// records which answer it stood on and who did it.
func TestReleaseDeletesOnlyItsHold(t *testing.T) {
	w := newHeldWorld(t)
	ctx := context.Background()
	q := w.person(t)
	w.join(t, w.team, applyMember{q.user, "member", ""})
	theirs := w.number(t, w.team)
	w.reads(t, w.team, theirs, q.user)
	w.reads(t, w.team, theirs, w.p.user)
	h, _ := w.removed(t, w.p)
	other, _ := w.removed(t, q)
	kept := w.kept(t, other)
	w.answers(t, w.p)
	ended, err := w.c.ReleaseHold(ctx, h.ID, "ana", 1)
	if err != nil || ended.Hold.ClosedAs != store.HoldReleased || ended.Hold.ClosedBy != "ana" {
		t.Fatalf("the release: %+v %v", ended, err)
	}
	if left := w.kept(t, h); len(left) != 0 {
		t.Fatalf("still sealed: %v", left)
	}
	if got := w.kept(t, other); !slices.Equal(got, kept) || len(kept) != 2 {
		t.Fatalf("the other hold: %v, was %v", got, kept)
	}
	var same bool
	if err := w.pool.QueryRow(ctx, `SELECT h.repeat_generation = a.generation AND h.repeat_version = a.version AND h.repeat_at = a.answer_at
		FROM contract_holds h JOIN contract_accounts a ON a.sub = h.sub WHERE h.id = $1`, h.ID).Scan(&same); err != nil || !same {
		t.Fatalf("the answer it stood on: %v %v", same, err)
	}
	if got := w.acts(t); !slices.Equal(got, []string{"hold_release enforce ana"}) {
		t.Fatalf("the acts: %v", got)
	}
	// The person comes back later to a plain membership.
	w.lists(t, w.p, "member")
	if r := w.apply(t, w.p); r.Counts.Added != 1 || r.Counts.Returned != 0 || len(w.live(t, w.p)) != 0 {
		t.Fatalf("after a release: %v", kinds(r))
	}
}

// pauseOf is a number's pause as stored.
func (w *applyWorld) pauseOf(t *testing.T, tenant, device uuid.UUID) (paused bool, cause string, seq int64) {
	t.Helper()
	w.in(t, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT paused, coalesce(pause_cause, ''), pause_seq FROM devices WHERE id = $1`, device).Scan(&paused, &cause, &seq)
	})
	return paused, cause, seq
}

// Two holds keep one number's key: it captures on through the first
// release and stops with the last. Stopped, it does not start until a
// person holds its key. One a person paused keeps their cause, and one
// whose person's account is suspended still has somebody.
func TestReleaseKeepsCaptureForAnotherHold(t *testing.T) {
	w := newHeldWorld(t)
	ctx := context.Background()
	devices := store.NewDevices(w.pool)
	q := w.person(t)
	w.join(t, w.team, applyMember{q.user, "member", ""})
	w.reads(t, w.team, w.device, q.user)
	paused := w.number(t, w.team)
	w.reads(t, w.team, paused, w.p.user)
	if _, err := devices.Pause(ctx, w.team, paused, store.PauseActor{User: w.owner.user}); err != nil {
		t.Fatal(err)
	}
	_, cause, _ := w.pauseOf(t, w.team, paused)
	_, _, seq := w.pauseOf(t, w.team, w.device)
	first, _ := w.removed(t, w.p)
	last, _ := w.removed(t, q)
	w.answers(t, w.p)
	w.answers(t, q)
	if ended, err := w.c.ReleaseHold(ctx, first.ID, "ana", 1); err != nil || len(ended.Paused) != 0 || !sameSubs(ended.StillHeld, w.device) {
		t.Fatalf("the first release: %+v %v", ended, err)
	}
	if on, _, _ := w.pauseOf(t, w.team, w.device); on {
		t.Fatal("the first release paused the number")
	}
	if _, got, _ := w.pauseOf(t, w.team, paused); got != cause || cause == store.PauseForNoReader {
		t.Fatalf("a person's pause is now %q, was %q", got, cause)
	}
	if ended, err := w.c.ReleaseHold(ctx, last.ID, "ana", 1); err != nil || !sameSubs(ended.Paused, w.device) || len(ended.StillHeld) != 0 {
		t.Fatalf("the last release: %+v %v", ended, err)
	}
	if on, got, now := w.pauseOf(t, w.team, w.device); !on || got != store.PauseForNoReader || now != seq+1 {
		t.Fatalf("after the last release: %v %q %d, was %d", on, got, now, seq)
	}
	start := func() error { return devices.SetPaused(ctx, w.team.String(), w.device.String(), false) }
	if err := start(); !errors.Is(err, store.ErrNoReader) {
		t.Fatalf("a start with no reader: %v", err)
	}
	w.reads(t, w.team, w.device, w.owner.user)
	if err := start(); err != nil {
		t.Fatalf("a start with a reader: %v", err)
	}
}

// A lift gives everything back: at enforce with the document's role and
// only while it lists the person, in an unsettled generation too; at
// observe and off with the role they had, whatever the document says.
func TestLiftHold(t *testing.T) {
	for name, c := range map[string]struct {
		make func(*testing.T, *heldWorld)
		role string
		act  string
	}{
		"listed at enforce": {func(t *testing.T, w *heldWorld) { w.lists(t, w.p, "admin"); w.settle(t, "unread") }, "admin", "hold_lift enforce ana"},
		"at observe":        {func(t *testing.T, w *heldWorld) { w.exec(t, `UPDATE contract_state SET mode = 'observe'`) }, "member", "hold_lift observe ana"},
		"at off": {func(t *testing.T, w *heldWorld) {
			w.exec(t, `UPDATE contract_state SET mode = 'off', events_paused_at = clock_timestamp()`)
		}, "member", "hold_lift off ana"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			w := newHeldWorld(t)
			before := w.live(t, w.p)
			h, _ := w.removed(t, w.p)
			c.make(t, w)
			if _, err := w.c.LiftHold(ctx, h.ID, ""); err == nil {
				t.Fatal("a lift by nobody")
			}
			ended, err := w.c.LiftHold(ctx, h.ID, "ana")
			if err != nil || ended.Hold.ClosedAs != store.HoldReturned || ended.Hold.ClosedBy != "ana" || ended.Restored != 1 {
				t.Fatalf("the lift: %+v %v", ended, err)
			}
			if role, _ := w.membership(t, w.team, w.p.user); role != c.role || !slices.Equal(w.live(t, w.p), before) {
				t.Fatalf("back as %q with %v", role, w.live(t, w.p))
			}
			if got := w.acts(t); !slices.Equal(got, []string{c.act}) {
				t.Fatalf("the acts: %v", got)
			}
			if _, err := w.c.LiftHold(ctx, h.ID, "ana"); !errors.Is(err, store.ErrHoldNotOpen) {
				t.Fatalf("a second lift: %v", err)
			}
		})
	}
}

// The platform is told once of a hold, one that ended too.
func TestHoldTold(t *testing.T) {
	w := newHeldWorld(t)
	ctx := context.Background()
	h, _ := w.removed(t, w.p)
	w.lists(t, w.p, "member")
	w.apply(t, w.p)
	if err := w.c.HoldTold(ctx, h.ID, "ana"); err != nil {
		t.Fatal(err)
	}
	if err := w.c.HoldTold(ctx, h.ID, "bia"); !errors.Is(err, store.ErrHoldTold) {
		t.Fatalf("a second time: %v", err)
	}
	holds, err := w.c.Holds(ctx, false)
	if err != nil || len(holds) != 1 || holds[0].ToldBy != "ana" || holds[0].ToldAt == nil {
		t.Fatalf("the hold: %+v %v", holds, err)
	}
	if got := w.acts(t); !slices.Equal(got, []string{"hold_told enforce ana"}) {
		t.Fatalf("the acts: %v", got)
	}
}

// The housekeeping forgets a hold 13 months after its end, and never one
// still open.
func TestRetainHolds(t *testing.T) {
	w := newHeldWorld(t)
	ctx := context.Background()
	open, _ := w.removed(t, w.p)
	ended := map[string]uuid.UUID{}
	for age, name := range map[string]string{"13 months 1 day": "old", "12 months 28 days": "recent"} {
		q := w.person(t)
		inTenantTx(ctx, t, w.pool, w.team, func(tx pgx.Tx) error {
			id, err := hold(ctx, tx, w.team, q.user)
			ended[name] = id
			return err
		})
		w.exec(t, `UPDATE contract_holds SET closed_at = clock_timestamp() - $2::interval, closed_as = 'gone' WHERE id = $1`, ended[name], age)
	}
	w.exec(t, `UPDATE contract_holds SET opened_at = clock_timestamp() - interval '3 years'`)
	if _, _, err := store.Housekeeping(ctx, w.pool, time.Hour); err != nil {
		t.Fatal(err)
	}
	holds, err := w.c.Holds(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	var left []uuid.UUID
	for _, h := range holds {
		left = append(left, h.ID)
	}
	if !sameSubs(left, open.ID, ended["recent"]) {
		t.Fatalf("left: %v, open %s, ended %v", left, open.ID, ended)
	}
}

// An operator's removal is the same loss: held for a number or the last
// owner, never for a generation nobody read, and opened by their name.
func TestHoldOfAnOperatorsRemoval(t *testing.T) {
	w := newHeldWorld(t)
	ctx := context.Background()
	w.settle(t, "unconfirmed")
	q := w.person(t)
	w.join(t, w.team, applyMember{q.user, "member", ""})
	if l, err := w.c.RemoveByOperatorForTest(ctx, w.team, q.user, q.sub, "ana"); err != nil || l.Hold != uuid.Nil {
		t.Fatalf("a removal that strands nothing: %+v %v", l, err)
	}
	l, err := w.c.RemoveByOperatorForTest(ctx, w.team, w.p.user, w.p.sub, "ana")
	if err != nil || l.Hold == uuid.Nil {
		t.Fatalf("a removal that strands: %+v %v", l, err)
	}
	h := w.open(t)[0]
	if h.ID != l.Hold || h.Operator != "ana" || h.Generation != nil || h.Version != nil || h.Unsettled || h.Strands != 1 {
		t.Fatalf("the hold: %+v", h)
	}
}
