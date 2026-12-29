package store_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/migrate"
	"whatserver2/internal/pg"
	"whatserver2/internal/pgtest"
	"whatserver2/internal/store"
)

// The mode with enforce in it (0057): which switches SetMode does, what the
// way back leaves alone, and that it gets its turn.

func enforceMode(t testing.TB, pool *pgxpool.Pool) {
	t.Helper()
	store.EnforceModeForTest(t, pool)
}

// contractRows is every row of the contract's tables that a switch of mode
// could touch, as text: contract_state without the mode and its two times
// when moved, whole otherwise.
func contractRows(ctx context.Context, t *testing.T, pool *pgxpool.Pool, moved bool) []string {
	t.Helper()
	state := `to_jsonb(s)`
	if moved {
		state += ` - 'mode' - 'mode_changed_at' - 'updated_at'`
	}
	rows, err := pool.Query(ctx, `SELECT 'state ' || (`+state+`)::text FROM contract_state s
		UNION ALL SELECT 'settings ' || to_jsonb(s)::text FROM contract_settings_state s
		UNION ALL SELECT 'entitlements ' || to_jsonb(s)::text FROM contract_ent_state s
		UNION ALL SELECT 'account ' || to_jsonb(s)::text FROM contract_accounts s
		UNION ALL SELECT 'workspace ' || to_jsonb(s)::text FROM contract_workspaces s
		UNION ALL SELECT 'section ' || to_jsonb(s)::text FROM contract_sections s
		ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Every switch SetMode is asked for: to enforce never, from enforce to off
// never, each with nothing written; from enforce to observe the mode moves
// alone, every process is told, and the events, the round, the settings and
// the assistants switch stay byte for byte.
func TestContractSetModeAndEnforce(t *testing.T) {
	backends := &pgtest.Backends{}
	pool := pgtest.FreshWith(t, migrate.Run, backends.Configure)
	ctx := context.Background()
	c := store.NewContract(pool)
	mode := func() string {
		t.Helper()
		s, err := c.State(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if s.Enforcing() != (s.Mode == "enforce") {
			t.Fatalf("mode %s: enforcing %v", s.Mode, s.Enforcing())
		}
		return s.Mode
	}
	refused := func(to string, want error) {
		t.Helper()
		from, before := mode(), contractRows(ctx, t, pool, false)
		if ch, err := c.SetMode(ctx, to); !errors.Is(err, want) || ch != (store.ContractModeChange{}) {
			t.Fatalf("%s to %s: %+v %v, want %v", from, to, ch, err, want)
		}
		if !slices.Equal(contractRows(ctx, t, pool, false), before) {
			t.Fatalf("%s to %s: refused, and written", from, to)
		}
	}
	// An off period behind, the round done, settings and the assistants
	// switch on, and a document.
	for _, m := range []string{store.ContractObserve, store.ContractOff, store.ContractObserve} {
		if _, err := c.SetMode(ctx, m); err != nil {
			t.Fatal(err)
		}
		refused("sideways", store.ErrContractMode)
		refused(store.ContractEnforce, store.ErrContractModeStep)
	}
	_, sub, home := heldPerson(t, pool)
	gen := uuid.New()
	storeDocs(t, c, store.ContractAnswer, contractDoc(sub, gen, 1, "active", home))
	if done, err := c.RoundDone(ctx, gen); err != nil || !done {
		t.Fatalf("the round: %v %v", done, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE contract_settings_state SET mode = 'on', assistants = 'on'`); err != nil {
		t.Fatal(err)
	}
	listen, err := pgx.ConnectConfig(ctx, pool.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close(ctx) //nolint:errcheck // a test's listener

	enforceMode(t, pool)
	refused(store.ContractOff, store.ErrContractModeStep)
	refused(store.ContractEnforce, store.ErrContractModeStep)
	refused("sideways", store.ErrContractMode)
	if _, err := listen.Exec(ctx, "LISTEN "+store.ContractModeChannel); err != nil {
		t.Fatal(err)
	}
	before, was := contractRows(ctx, t, pool, true), dbClock(t, pool, "0 seconds")
	ch, err := c.SetMode(ctx, store.ContractObserve)
	if err != nil || ch != (store.ContractModeChange{From: store.ContractEnforce, To: store.ContractObserve, Changed: true}) {
		t.Fatalf("the way back: %+v %v", ch, err)
	}
	if after := contractRows(ctx, t, pool, true); !slices.Equal(after, before) {
		t.Fatalf("the way back touched more than the mode:\nbefore %v\nafter  %v", before, after)
	}
	s, err := c.State(ctx)
	if err != nil || s.Mode != store.ContractObserve || s.Enforcing() || !s.ModeChangedAt.After(was) || len(s.EventsOff) != 1 || s.EventsPausedAt != nil {
		t.Fatalf("after the way back: %+v %v", s, err)
	}
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := backends.Notice(wait, listen, store.ContractModeChannel, "mode"); err != nil {
		t.Fatalf("no notice of the way back: %v", err)
	}
	before = contractRows(ctx, t, pool, false)
	if ch, err := c.SetMode(ctx, store.ContractObserve); err != nil || ch.Changed || !slices.Equal(contractRows(ctx, t, pool, false), before) {
		t.Fatalf("observe while observing: %+v %v", ch, err)
	}
}

// The database refuses enforce while events are paused, before the first
// observe, and with no dry run read; each alone.
func TestContractEnforceShape(t *testing.T) {
	pool := pgtest.Fresh(t, migrate.Run)
	ctx := context.Background()
	const read = `apply_read_generation = gen_random_uuid(), apply_read_at = clock_timestamp(), apply_read_by = 'x', apply_read_digest = sha256('x')`
	for _, s := range []struct {
		name, set string
		ok        bool
	}{
		{"events paused", read + `, events_from = clock_timestamp(), events_paused_at = clock_timestamp()`, false},
		{"never observed", read, false},
		{"no dry run read", `events_from = clock_timestamp()`, false},
		{"all it needs", read + `, events_from = clock_timestamp()`, true},
	} {
		_, err := pool.Exec(ctx, `UPDATE contract_state SET mode = 'enforce', `+s.set)
		var pgErr *pgconn.PgError
		if s.ok != (err == nil) || (err != nil && (!errors.As(err, &pgErr) || pgErr.Code != "23514")) {
			t.Errorf("enforce with %s: %v", s.name, err)
		}
	}
}

// sharing runs fn in a transaction that holds the contract's state FOR
// SHARE, as each apply does.
func sharing(ctx context.Context, pool *pgxpool.Pool, fn func(pgx.Tx) error) error {
	return pg.InTx(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM contract_state FOR SHARE`); err != nil {
			return err
		}
		return fn(tx)
	})
}

// The way back waits for an apply in flight, and one that comes after it
// waits behind it: that is what gives it its turn. Plain reads go on.
func TestContractWayBackQueues(t *testing.T) {
	backends := &pgtest.Backends{}
	pool := pgtest.FreshWith(t, migrate.Run, backends.Configure)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c := store.NewContract(pool)
	enforceMode(t, pool)
	switched := make(chan error, 1)
	err := sharing(ctx, pool, func(pgx.Tx) error {
		go func() {
			_, err := c.SetMode(ctx, store.ContractObserve)
			switched <- err
		}()
		for {
			if waiting, err := backends.Waiting(ctx, pool); err != nil {
				return err
			} else if waiting {
				break
			}
		}
		if s, err := c.State(ctx); err != nil || !s.Enforcing() {
			t.Errorf("read while the way back waits: %+v %v", s, err)
		}
		// The next one does not pass it.
		err := pg.InTx(ctx, pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '100ms'`); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `SELECT 1 FROM contract_state FOR SHARE`)
			return err
		})
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
			t.Errorf("a later apply beside a waiting way back: %v, want its lock's timeout", err)
		}
		select {
		case err := <-switched:
			t.Errorf("the way back passed an apply in flight: %v", err)
			switched <- err
		default:
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-switched; err != nil {
		t.Fatal(err)
	}
	if s, err := c.State(ctx); err != nil || s.Mode != store.ContractObserve {
		t.Fatalf("after the way back: %+v %v", s, err)
	}
}

// Under applies that never leave the row unshared the way back still gets
// its turn, within 15 seconds: each apply here ends only once a later one
// shares the row too, or at its budget, and with the row's lock alone the
// switch would wait for ever.
func TestContractWayBackUnderAStreamOfApplies(t *testing.T) {
	const appliers, budget = 4, time.Second
	pool := pgtest.Fresh(t, migrate.Run)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c := store.NewContract(pool)
	enforceMode(t, pool)
	stop := make(chan struct{})
	errs := make(chan error, appliers)
	var taken atomic.Int64
	var wg sync.WaitGroup
	apply := func(pgx.Tx) error {
		mine, over := taken.Add(1), time.After(budget)
		look := time.NewTicker(time.Millisecond)
		defer look.Stop()
		for taken.Load() == mine {
			select {
			case <-look.C:
			case <-over:
				return nil
			case <-stop:
				return nil
			}
		}
		return nil
	}
	for range appliers {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := sharing(ctx, pool, apply); err != nil {
					errs <- err
					return
				}
			}
		})
	}
	// The stream runs: it has turned over a few times.
	for taken.Load() < 5*appliers && len(errs) == 0 {
		time.Sleep(time.Millisecond)
	}
	turn, done := context.WithTimeout(ctx, 15*time.Second)
	defer done()
	_, err := c.SetMode(turn, store.ContractObserve)
	close(stop)
	wg.Wait()
	if err != nil {
		t.Fatalf("the way back under a stream of applies: %v", err)
	}
	select {
	case err := <-errs:
		t.Fatal(err)
	default:
	}
}
