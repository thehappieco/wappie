package store_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/migrate"
	"whatserver2/internal/obs"
	"whatserver2/internal/pgtest"
	"whatserver2/internal/store"
)

// What a sub's last answer said against the stored document
// (contract_accounts.answer_*), and the documents refused for their
// personal workspace.

// answered is a row's answer_*, nil for a sub with no answer kept.
type answered struct {
	At      time.Time
	Version int64
	Agrees  bool
}

func readAnswer(t *testing.T, pool *pgxpool.Pool, sub uuid.UUID) *answered {
	t.Helper()
	var at *time.Time
	var version *int64
	var agrees *bool
	if err := pool.QueryRow(context.Background(), `SELECT answer_at, answer_version, answer_agrees FROM contract_accounts WHERE sub = $1`, sub).
		Scan(&at, &version, &agrees); err != nil {
		t.Fatal(err)
	}
	if at == nil {
		return nil
	}
	return &answered{*at, *version, *agrees}
}

// An answer agrees when it is the newer document, or the stored one's
// version with its status and its workspaces; the same version with
// anything else is an ERROR recorded by class, and a lower version a WARN.
// A feed page says nothing of an answer.
func TestContractAnswers(t *testing.T) {
	pool := pgtest.Fresh(t, migrate.Run)
	var logged bytes.Buffer
	ctx := obs.WithLogger(context.Background(), slog.New(slog.NewTextHandler(&logged, nil)))
	c := store.NewContract(pool)
	_, sub, home := heldPerson(t, pool)
	gen, one, two := uuid.New(), uuid.New(), uuid.New()
	in := func(id uuid.UUID, role, status string, wversion int64) store.ContractDocWorkspace {
		return store.ContractDocWorkspace{ID: id, Role: role, Status: status, WVersion: wversion}
	}
	a, b := in(one, "member", "open", 1), in(two, "admin", "open", 1)
	const older, differs = "contract: an answer is older than the stored document", "contract: an answer differs from the stored document of its version"
	send := func(from store.ContractSource, doc store.ContractDoc, want store.ContractDocOutcome) {
		t.Helper()
		logged.Reset()
		if _, err := pool.Exec(ctx, `UPDATE contract_state SET error_class = NULL, error_at = NULL`); err != nil {
			t.Fatal(err)
		}
		if out, err := c.StoreDocuments(ctx, from, doc); err != nil || out[0] != want {
			t.Fatalf("version %d: %v %v, want %s", doc.Version, out, err, want)
		}
	}

	// A page's document alone: no answer.
	send(store.ContractFeed, contractDoc(sub, gen, 4, "active", home, a), store.ContractDocStored)
	if got := readAnswer(t, pool, sub); got != nil {
		t.Fatalf("a feed page wrote an answer: %+v", got)
	}

	for _, s := range []struct {
		name   string
		doc    store.ContractDoc
		want   store.ContractDocOutcome
		agrees bool
		line   string
	}{
		{"newer", contractDoc(sub, gen, 5, "active", home, a, b), store.ContractDocStored, true, ""},
		{"the same", contractDoc(sub, gen, 5, "active", home, a, b), store.ContractDocKept, true, ""},
		{"the same, its teams in another order and renamed", contractDoc(sub, gen, 5, "active", home, in(two, "admin", "open", 7), a), store.ContractDocKept, true, ""},
		{"a team less", contractDoc(sub, gen, 5, "active", home, a), store.ContractDocKept, false, differs},
		{"a team more", contractDoc(sub, gen, 5, "active", home, a, b, in(uuid.New(), "member", "open", 1)), store.ContractDocKept, false, differs},
		{"another team", contractDoc(sub, gen, 5, "active", home, a, in(uuid.New(), "admin", "open", 1)), store.ContractDocKept, false, differs},
		{"another role", contractDoc(sub, gen, 5, "active", home, a, in(two, "owner", "open", 1)), store.ContractDocKept, false, differs},
		{"a team closed", contractDoc(sub, gen, 5, "active", home, a, in(two, "admin", "closed", 1)), store.ContractDocKept, false, differs},
		{"another status", contractDoc(sub, gen, 5, "disabled", home, a, b), store.ContractDocKept, false, differs},
		{"the same again", contractDoc(sub, gen, 5, "active", home, a, b), store.ContractDocKept, true, ""},
		{"lower", contractDoc(sub, gen, 3, "active", home, a, b), store.ContractDocKept, false, older},
		{"newer again", contractDoc(sub, gen, 6, "active", home, a), store.ContractDocStored, true, ""},
	} {
		since := dbClock(t, pool, "0 seconds")
		send(store.ContractAnswer, s.doc, s.want)
		got := readAnswer(t, pool, sub)
		if got == nil || got.At.Before(since) || got.Version != s.doc.Version || got.Agrees != s.agrees {
			t.Fatalf("%s: %+v, want version %d agreeing %v", s.name, got, s.doc.Version, s.agrees)
		}
		if acc := readAccount(t, pool, sub); acc.FreshAt == nil || acc.FreshAt.Before(since) {
			t.Fatalf("%s: an answer did not refresh: %+v", s.name, acc)
		}
		level, class := "", ""
		switch s.line {
		case differs:
			level, class = "level=ERROR", store.ContractErrorAnswerConflict
		case older:
			level = "level=WARN"
		}
		if s.line == "" && logged.Len() != 0 || !strings.Contains(logged.String(), s.line) || !strings.Contains(logged.String(), level) {
			t.Fatalf("%s: logged %q", s.name, logged.String())
		}
		if st, err := c.State(ctx); err != nil || st.ErrorClass != class {
			t.Fatalf("%s: the ERROR recorded %q (%v), want %q", s.name, st.ErrorClass, err, class)
		}
	}

	// Pages after it, of a kept version and of a newer one: the answer
	// stays as it was, and neither is a conflict.
	last := readAnswer(t, pool, sub)
	send(store.ContractFeed, contractDoc(sub, gen, 6, "disabled", home), store.ContractDocKept)
	send(store.ContractFeed, contractDoc(sub, gen, 7, "active", home), store.ContractDocStored)
	if got := readAnswer(t, pool, sub); got == nil || !got.At.Equal(last.At) || *got != (answered{got.At, last.Version, last.Agrees}) {
		t.Fatalf("a page changed the answer: %+v, was %+v", got, last)
	}
	if st, err := c.State(ctx); err != nil || st.ErrorClass != "" {
		t.Fatalf("a page recorded %q (%v)", st.ErrorClass, err)
	}
}

// What forgets a sub's version forgets its answer with it: a not_found, a
// page with a document Wappie cannot hold, and a restart, which also forgets
// each workspace's applied wversion and keeps whose suspension it is, the
// applied times and the dry run read.
func TestContractAnswersForgotten(t *testing.T) {
	pool := pgtest.Fresh(t, migrate.Run)
	ctx := context.Background()
	c := store.NewContract(pool)
	_, sub, home := heldPerson(t, pool)
	gen := uuid.New()
	doc := func(v int64) store.ContractDoc { return contractDoc(sub, gen, v, "active", home) }
	answer := func(v int64) {
		t.Helper()
		storeDocs(t, c, store.ContractAnswer, doc(v))
		if got := readAnswer(t, pool, sub); got == nil || !got.Agrees {
			t.Fatalf("version %d's answer: %+v", v, got)
		}
	}
	forgotten := func(what string) {
		t.Helper()
		acc := readAccount(t, pool, sub)
		if got := readAnswer(t, pool, sub); got != nil || acc.Version != nil || acc.DocVersion == nil {
			t.Fatalf("%s: answer %+v, account %+v", what, got, acc)
		}
	}
	answer(1)
	if err := c.Unfollowed(ctx, sub); err != nil {
		t.Fatal(err)
	}
	forgotten("a not_found")

	answer(2)
	bad := doc(3)
	bad.Workspaces = nil
	commit(ctx, t, c, store.ContractPage{After: 0, SeenGeneration: &gen, Generation: gen, NextAfter: 3, PublishedThrough: dbClock(t, pool, "-1 minute"),
		Docs: []store.ContractDoc{bad}})
	forgotten("a page's refused document")

	answer(4)
	enforceMode(t, pool)
	if _, err := pool.Exec(ctx, `UPDATE contract_workspaces SET applied_wversion = 1, applied_status = 'closed'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE contract_accounts SET applied_generation = $1, applied_version = 4, applied_disabled_at = clock_timestamp()`, gen); err != nil {
		t.Fatal(err)
	}
	next := uuid.New()
	if done, err := c.Restart(ctx, &gen, 3, &next, true); err != nil || !done {
		t.Fatalf("the restart: %v %v", done, err)
	}
	forgotten("a restart")
	var wversions, closed, times, read int
	if err := pool.QueryRow(ctx, `SELECT count(applied_wversion), count(*) FILTER (WHERE applied_status = 'closed'),
		(SELECT count(applied_disabled_at) FROM contract_accounts), (SELECT count(*) FROM contract_state WHERE apply_read_generation = $1)
		FROM contract_workspaces`, gen).Scan(&wversions, &closed, &times, &read); err != nil {
		t.Fatal(err)
	}
	if wversions != 0 || closed != 1 || times != 1 || read != 1 {
		t.Fatalf("after the restart: %d applied wversions, %d applied statuses, %d applied times, read mark %d", wversions, closed, times, read)
	}
}

// An active or disabled document without its one personal workspace first is
// not a state the platform has (README 6.2), and never means "remove this
// person everywhere": refused from an answer and from a page alike, with the
// last good document, its answer and its freshness as they were. A closed
// account has no workspaces.
func TestContractDocumentsNeedThePersonalWorkspace(t *testing.T) {
	pool := pgtest.Fresh(t, migrate.Run)
	var logged bytes.Buffer
	ctx := obs.WithLogger(context.Background(), slog.New(slog.NewTextHandler(&logged, nil)))
	c := store.NewContract(pool)
	_, sub, home := heldPerson(t, pool)
	gen, team := uuid.New(), uuid.New()
	personal := store.ContractDocWorkspace{ID: home, Kind: "personal", Role: "owner", Status: "open", WVersion: 1}
	second := store.ContractDocWorkspace{ID: uuid.New(), Kind: "personal", Role: "owner", Status: "open", WVersion: 1}
	in := store.ContractDocWorkspace{ID: team, Kind: "team", Role: "member", Status: "open", WVersion: 1}
	storeDocs(t, c, store.ContractAnswer, contractDoc(sub, gen, 1, "active", home, in))
	account, answer := readAccount(t, pool, sub), readAnswer(t, pool, sub)
	for _, s := range []struct {
		name       string
		status     string
		workspaces []store.ContractDocWorkspace
	}{
		{"none", "active", nil},
		{"none, disabled", "disabled", nil},
		{"a team alone", "active", []store.ContractDocWorkspace{in}},
		{"the team first", "active", []store.ContractDocWorkspace{in, personal}},
		{"two personal", "active", []store.ContractDocWorkspace{personal, second}},
		{"a second personal last", "disabled", []store.ContractDocWorkspace{personal, in, second}},
	} {
		for _, from := range []store.ContractSource{store.ContractAnswer, store.ContractFeed} {
			logged.Reset()
			bad := contractDoc(sub, gen, 2, s.status, home)
			bad.Workspaces = s.workspaces
			good := contractDoc(uuid.New(), gen, 1, "active", uuid.New())
			out, err := c.StoreDocuments(ctx, from, bad, good)
			if err != nil || out[0] != store.ContractDocInvalid || out[1] != store.ContractDocStored {
				t.Fatalf("%s: %v %v", s.name, out, err)
			}
			if !strings.Contains(logged.String(), `level=ERROR msg="contract: a document cannot be stored" sub=`+sub.String()) ||
				!strings.Contains(logged.String(), "reason=personal_missing") {
				t.Fatalf("%s: the ERROR: %q", s.name, logged.String())
			}
			if got := readAccount(t, pool, sub); *got.Version != 1 || *got.DocVersion != 1 || *got.Status != "active" || !got.FreshAt.Equal(*account.FreshAt) {
				t.Fatalf("%s: the last good document: %+v", s.name, got)
			}
			if got := readAnswer(t, pool, sub); got == nil || !got.At.Equal(answer.At) || !got.Agrees {
				t.Fatalf("%s: the last good answer: %+v", s.name, got)
			}
		}
	}
	closed := contractDoc(sub, gen, 2, "closed", home)
	closed.Workspaces = nil
	if out := storeDocs(t, c, store.ContractAnswer, closed); out[0] != store.ContractDocStored {
		t.Fatalf("a closed account's document: %v", out)
	}
	if got := readAccount(t, pool, sub); *got.Status != "closed" || *got.Version != 2 {
		t.Fatalf("a closed account: %+v", got)
	}
}
