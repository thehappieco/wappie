package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/store"
)

// Wappie Cloud's share of the settings part (R7, migration 0055): the
// switch and the heartbeat judged on the database's clock, the leader's
// skip rules, the claim, the act and its document (DS3), the stand-in, and
// the notices.

// cloudCommand takes a wappie-cloud licence.release by sub in the team,
// drawn from sub's stored document, with no result yet; again for one
// delivered again.
func (w *actWorld) cloudCommand(t *testing.T, user, sub uuid.UUID, again bool) store.ContractRun {
	t.Helper()
	w.cseq++
	id := uuid.New()
	w.execOne(t, `INSERT INTO contract_commands (id, producer, generation, cseq, workspace_id, wseq, kind, section, actor, issued_at,
		based_on_docs, body, body_key, signed_at, again)
		VALUES ($1, 'wappie-cloud', $2, $3, $4, $3, $5, 'installations', $6, clock_timestamp(), $7, '{}', $8, clock_timestamp(), $9)`,
		id, w.gen, w.cseq, w.tenant, kc.OpLicenceRelease, sub, fmt.Sprintf(`{%q:1}`, sub), make([]byte, 32), again)
	return store.ContractRun{ID: id, Workspace: w.tenant, Sub: sub, User: user}
}

// cloud sets the switch and the heartbeat, beat ago before the database's
// clock (nil: never beat).
func (w *actWorld) cloud(t *testing.T, mode string, ago *time.Duration) {
	t.Helper()
	var beat *string
	if ago != nil {
		s := fmt.Sprintf("%d milliseconds", ago.Milliseconds())
		beat = &s
	}
	w.execOne(t, `UPDATE contract_cloud_state SET mode = $1,
		beat_at = CASE WHEN $2::text IS NULL THEN NULL ELSE clock_timestamp() - $2::interval END`, mode, beat)
}

func ago(d time.Duration) *time.Duration { return &d }

// cloudLedger is a row's result and claim.
func (w *actWorld) cloudLedger(t *testing.T, id uuid.UUID) (actLedger, string) {
	t.Helper()
	var claimed *string
	if err := w.pool.QueryRow(context.Background(), `SELECT claimed_by FROM contract_commands WHERE id = $1`, id).Scan(&claimed); err != nil {
		t.Fatal(err)
	}
	if claimed == nil {
		return w.ledger(t, id), ""
	}
	return w.ledger(t, id), *claimed
}

// installations is the team's installations section: its state_seq, due
// in how long, parked; ok false when it has none.
func (w *actWorld) installations(t *testing.T) (seq int64, due time.Duration, parked, ok bool) {
	t.Helper()
	var dueAt, now time.Time
	err := w.pool.QueryRow(context.Background(), `SELECT state_seq, due_at, parked_at IS NOT NULL, clock_timestamp() FROM contract_sections
		WHERE workspace_id = $1 AND section = 'installations'`, w.tenant).Scan(&seq, &dueAt, &parked, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, 0, false, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return seq, dueAt.Sub(now), parked, true
}

// marks is a table of the test's own that a Cloud act's body writes and
// its render counts, as Cloud's tables are to its runners.
func (w *actWorld) marks(t *testing.T) {
	t.Helper()
	if _, err := w.pool.Exec(context.Background(), `CREATE TABLE cloud_marks (id uuid PRIMARY KEY, tenant_id uuid NOT NULL)`); err != nil {
		t.Fatal(err)
	}
}

// markBody is a Cloud act's body that writes one mark of the act and runs.
func markBody(workspace, id uuid.UUID) store.CloudBody {
	return func(ctx context.Context, tx pgx.Tx) (store.CommandResult, error) {
		if _, err := tx.Exec(ctx, `INSERT INTO cloud_marks (id, tenant_id) VALUES ($1, $2)`, id, workspace); err != nil {
			return store.CommandResult{}, err
		}
		return store.CommandResult{Outcome: store.CommandRan}, nil
	}
}

// markDoc is a rendered document: the marks it saw.
type markDoc struct {
	Marks int `json:"marks"`
}

// markRender renders the marks of the workspace; seen, when not nil, keeps
// the last count rendered.
func markRender(seen *int) store.CloudRender {
	return func(ctx context.Context, tx pgx.Tx, workspace uuid.UUID) (store.CloudSection, error) {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM cloud_marks WHERE tenant_id = $1`, workspace).Scan(&n); err != nil {
			return store.CloudSection{}, err
		}
		if seen != nil {
			*seen = n
		}
		data, err := json.Marshal(markDoc{Marks: n})
		return store.CloudSection{Accepts: []string{kc.OpLicenceRelease}, Data: data}, err
	}
}

func marksOf(t *testing.T, data []byte) int {
	t.Helper()
	var d markDoc
	if err := json.Unmarshal(data, &d); err != nil {
		t.Fatalf("a document's data %q: %v", data, err)
	}
	return d.Marks
}

// TestCloudFreshness: Cloud is fresh while on and its beat is within 120
// seconds, on the database's clock only: 100 s ago is fresh, 121 s ago
// stale, and off is stale however fresh the beat. The switch refuses a mode
// it does not know and any change the platform was not told of; a change
// makes every installations section with a Cloud document due now and
// notifies the mode channel. The heartbeat keeps the version, cut to 64
// bytes.
func TestCloudFreshness(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	fresh := func(what string, want bool) {
		t.Helper()
		st, err := w.c.CloudStatus(ctx)
		if err != nil || st.Fresh != want {
			t.Fatalf("%s: %+v %v, want fresh %v", what, st, err, want)
		}
	}
	fresh("never beat", false)
	if _, err := w.c.SetCloudMode(ctx, "read", true); !errors.Is(err, store.ErrCloudMode) {
		t.Fatalf("a mode Cloud has not: %v", err)
	}
	if _, err := w.c.SetCloudMode(ctx, store.CloudOn, false); !errors.Is(err, store.ErrSettingsTellPlatform) {
		t.Fatalf("on, the platform not told: %v", err)
	}
	if mode, err := w.c.CloudMode(ctx); err != nil || mode != store.CloudOff {
		t.Fatalf("after the refusals: %q %v", mode, err)
	}
	w.cloud(t, store.CloudOn, ago(100*time.Second))
	fresh("100 s ago", true)
	w.cloud(t, store.CloudOn, ago(121*time.Second))
	fresh("121 s ago", false)
	w.cloud(t, store.CloudOff, ago(0))
	fresh("off, beating now", false)

	// The switch: a document stored (Cloud measures only while on), its
	// section due later.
	w.cloud(t, store.CloudOn, ago(0))
	if _, _, err := w.c.MeasureCloudSection(ctx, w.tenant, staticRender(`{"marks":0}`)); err != nil {
		t.Fatal(err)
	}
	w.execOne(t, `UPDATE contract_sections SET due_at = clock_timestamp() + interval '1 hour' WHERE workspace_id = $1 AND section = 'installations'`,
		w.tenant)
	w.cloud(t, store.CloudOff, nil)
	conn, err := pgx.ConnectConfig(ctx, w.pool.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }() //nolint:errcheck // a test's listener
	if _, err := conn.Exec(ctx, `LISTEN `+store.ContractModeChannel); err != nil {
		t.Fatal(err)
	}
	change, err := w.c.SetCloudMode(ctx, store.CloudOn, true)
	if err != nil || !change.Changed || change.From != store.CloudOff || change.To != store.CloudOn {
		t.Fatalf("on: %+v %v", change, err)
	}
	if _, due, _, _ := w.installations(t); due > 0 {
		t.Fatalf("the installations section after the switch: due in %v", due)
	}
	waitNotice(ctx, t, conn, "cloud")
	if change, err := w.c.SetCloudMode(ctx, store.CloudOn, true); err != nil || change.Changed {
		t.Fatalf("on again: %+v %v", change, err)
	}
	fresh("on, never beat", false)
	long := strings.Repeat("é", 40)
	if err := w.c.CloudBeat(ctx, long); err != nil {
		t.Fatal(err)
	}
	fresh("on, beating", true)
	st, err := w.c.CloudStatus(ctx)
	if err != nil || st.Version != strings.Repeat("é", 32) || st.BeatAt == nil || st.StaleAt == nil ||
		!st.StaleAt.Equal(st.BeatAt.Add(store.CloudFreshFor)) || st.Documents != 1 {
		t.Fatalf("the status: %+v %v", st, err)
	}
}

// staticRender renders data as it is.
func staticRender(data string) store.CloudRender {
	return func(context.Context, pgx.Tx, uuid.UUID) (store.CloudSection, error) {
		return store.CloudSection{Accepts: []string{}, Data: []byte(data)}, nil
	}
}

// waitNotice waits for payload on conn's channels, other payloads skipped.
func waitNotice(ctx context.Context, t *testing.T, conn *pgx.Conn, payload string) {
	t.Helper()
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		n, err := conn.WaitForNotification(wait)
		if err != nil {
			t.Fatalf("no notice %q: %v", payload, err)
		}
		if n.Payload == payload {
			return
		}
	}
}

// TestCloudNextCommand: the leader's executor never gets a wappie-cloud
// row while Cloud is fresh, and the row holds no Wappie row back; once
// Cloud is stale or off it gets it, but never one delivered again, which
// waits for Cloud (and holds back the later rows of its workspace). Its
// retry time counts no Cloud row while Cloud is fresh. Cloud's runner gets
// its open rows, the one delivered again included, and no Wappie row.
func TestCloudNextCommand(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	admin, adminSub := w.actor(t, "admin", "admin")
	cloud := w.cloudCommand(t, admin, adminSub, false)
	rename := w.command(t, kc.OpItemRename, admin, adminSub)
	next := func(what string, want uuid.UUID) {
		t.Helper()
		cmd, ok, err := w.c.NextCommand(ctx)
		switch {
		case err != nil:
			t.Fatalf("%s: %v", what, err)
		case want == uuid.Nil && ok:
			t.Fatalf("%s: got %s (%s), want none", what, cmd.ID, cmd.Producer)
		case want != uuid.Nil && (!ok || cmd.ID != want):
			t.Fatalf("%s: got %s (%v), want %s", what, cmd.ID, ok, want)
		}
	}
	nextCloud := func(what string, want uuid.UUID) {
		t.Helper()
		cmd, ok, err := w.c.NextCloudCommand(ctx)
		if err != nil || !ok || cmd.ID != want || cmd.Producer != store.ProducerWappieCloud || cmd.ClaimedBy != "" {
			t.Fatalf("%s: %+v %v %v, want %s", what, cmd.ID, ok, err, want)
		}
	}
	w.cloud(t, store.CloudOn, ago(0))
	next("Cloud fresh", rename.ID)
	nextCloud("Cloud fresh", cloud.ID)
	w.cloud(t, store.CloudOn, ago(121*time.Second))
	next("Cloud stale", cloud.ID)
	w.cloud(t, store.CloudOff, ago(0))
	next("Cloud off", cloud.ID)

	// A retry's wait: a Cloud row backing off counts only while the leader
	// answers it.
	if _, err := w.c.CommandRunFailed(ctx, cloud.ID, "store"); err != nil {
		t.Fatal(err)
	}
	if err := w.c.RefuseCommand(ctx, rename.ID, store.CommandResult{Code: store.CommandKindNotAccepted}); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := w.c.NextCommandAt(ctx); err != nil || !ok {
		t.Fatalf("a Cloud row backing off, Cloud off: %v %v", ok, err)
	}
	w.cloud(t, store.CloudOn, ago(0))
	if _, _, ok, err := w.c.NextCommandAt(ctx); err != nil || ok {
		t.Fatalf("a Cloud row backing off, Cloud fresh: %v %v", ok, err)
	}
	if err := w.c.RefuseCloudCommand(ctx, cloud.ID, store.CommandResult{Code: kc.CodeNotFound}, store.ProducerWappieCloud); err != nil {
		t.Fatal(err)
	}

	// Delivered again: it waits, Cloud stale or off, and so does the row
	// behind it; a Wappie row runs meanwhile.
	again := w.cloudCommand(t, admin, adminSub, true)
	behind := w.cloudCommand(t, admin, adminSub, false)
	later := w.command(t, kc.OpItemRename, admin, adminSub)
	w.cloud(t, store.CloudOff, nil)
	next("delivered again, Cloud off", later.ID)
	w.cloud(t, store.CloudOn, ago(121*time.Second))
	next("delivered again, Cloud stale", later.ID)
	if err := w.c.RefuseCommand(ctx, later.ID, store.CommandResult{Code: store.CommandKindNotAccepted}); err != nil {
		t.Fatal(err)
	}
	next("delivered again, nothing else", uuid.Nil)
	nextCloud("delivered again, for Cloud", again.ID)
	if err := w.c.RefuseCloudCommand(ctx, again.ID, store.CommandResult{Code: kc.CodeNotFound}, store.ProducerWappieCloud); err != nil {
		t.Fatal(err)
	}
	next("the row behind it, once answered", behind.ID)
	nextCloud("the row behind it, for Cloud", behind.ID)
	if err := w.c.RefuseCloudCommand(ctx, behind.ID, store.CommandResult{Code: store.CommandKindNotAccepted}, store.ProducerWappie); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := w.c.NextCloudCommand(ctx); err != nil || ok {
		t.Fatalf("a row the leader answered, for Cloud: %v %v", ok, err)
	}
}

// TestCloudJudge: R1 to R3 for a wappie-cloud row, in their order, on the
// leader's facts; a row that passes gives the act its local account. A
// Wappie row is not Cloud's, and based_on.docs that cannot be read is
// Wappie's bug.
func TestCloudJudge(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	admin, adminSub := w.actor(t, "admin", "admin")
	judge := func(what string, run store.ContractRun, rule, code string) {
		t.Helper()
		cmd, ok, err := w.c.NextCloudCommand(ctx)
		if err != nil || !ok || cmd.ID != run.ID {
			t.Fatalf("%s: the row %v %v", what, ok, err)
		}
		j, err := w.c.JudgeCloudCommand(ctx, cmd)
		switch {
		case err != nil:
			t.Fatalf("%s: %v", what, err)
		case code == "" && (j.Refusal != nil || j.Run != run):
			t.Fatalf("%s: %+v, want the run %+v", what, j, run)
		case code != "" && (j.Refusal == nil || j.Refusal.Code != code || j.Rule != rule || j.Refusal.Outcome != store.CommandRefused):
			t.Fatalf("%s: %+v, want %s %s", what, j, rule, code)
		case code == kc.CodeMembershipsBehind && j.Refusal.RetryAfter != 5:
			t.Fatalf("%s: retry_after %d", what, j.Refusal.RetryAfter)
		}
		if err := w.c.RefuseCloudCommand(ctx, run.ID, store.CommandResult{Code: kc.CodeNotFound}, store.ProducerWappieCloud); err != nil {
			t.Fatal(err)
		}
	}
	stranger := uuid.New()
	judge("an actor Wappie does not hold", w.cloudCommand(t, uuid.Nil, stranger, false), "R1", kc.CodeNotHeld)
	behind := w.cloudCommand(t, admin, adminSub, false)
	w.execOne(t, `UPDATE contract_commands SET based_on_docs = $2 WHERE id = $1`, behind.ID, fmt.Sprintf(`{%q:2}`, adminSub))
	judge("a document not applied", behind, "R2", kc.CodeMembershipsBehind)
	w.execOne(t, `UPDATE contract_workspaces SET status = 'closed' WHERE workspace_id = $1`, w.tenant)
	judge("a closed team", w.cloudCommand(t, admin, adminSub, false), "R3", kc.CodeTeamClosed)
	w.execOne(t, `UPDATE contract_workspaces SET status = 'open' WHERE workspace_id = $1`, w.tenant)
	judge("a run", w.cloudCommand(t, admin, adminSub, false), "", "")

	// At enforce R2 judges by what is applied, as the leader's executor.
	store.EnforceModeForTest(t, w.pool)
	judge("stored and not applied, at enforce", w.cloudCommand(t, admin, adminSub, false), "R2", kc.CodeMembershipsBehind)
	w.execOne(t, `UPDATE contract_accounts SET applied_version = version, applied_generation = generation WHERE sub = $1`, adminSub)
	judge("applied, at enforce", w.cloudCommand(t, admin, adminSub, false), "", "")
	for _, held := range []string{store.HeldWorkspaceMoving, store.HeldWorkspaceBusy, store.HeldReturnUnsettled} {
		w.execOne(t, `UPDATE contract_accounts SET apply_held = $2, apply_held_since = clock_timestamp() WHERE sub = $1`, adminSub, held)
		judge(held+", at enforce", w.cloudCommand(t, admin, adminSub, false), "R2", kc.CodeMembershipsBehind)
	}
	w.execOne(t, `UPDATE contract_accounts SET apply_held = $2 WHERE sub = $1`, adminSub, store.HeldEnableUnproven)
	judge("a part held that leaves no access open", w.cloudCommand(t, admin, adminSub, false), "", "")

	unrecorded := w.cloudCommand(t, admin, adminSub, false)
	cmd, _, err := w.c.NextCloudCommand(ctx)
	if err != nil || cmd.ID != unrecorded.ID {
		t.Fatalf("the row: %v", err)
	}
	elsewhere := uuid.New()
	cmd.Workspace = &elsewhere
	if j, err := w.c.JudgeCloudCommand(ctx, cmd); err != nil || j.Refusal == nil || j.Refusal.Code != kc.CodeNotFound || j.Rule != "R3" {
		t.Fatalf("a workspace not recorded: %+v %v", j, err)
	}
	cmd.Workspace = &w.tenant
	cmd.BasedOnDocs = json.RawMessage(`{"not-a-sub":1}`)
	if _, err := w.c.JudgeCloudCommand(ctx, cmd); !errors.Is(err, store.ErrCommandUnreadable) {
		t.Fatalf("based_on.docs unreadable: %v", err)
	}
	cmd.Producer = store.ProducerWappie
	if _, err := w.c.JudgeCloudCommand(ctx, cmd); !errors.Is(err, store.ErrNotCloudCommand) {
		t.Fatalf("a Wappie row: %v", err)
	}
}

// TestCloudAct: an act runs at the record's next seq, claims the row for
// Cloud, writes its result and the wseq memory of wappie-cloud, renders its
// document in its transaction and stores it at the act's seq, and makes
// the installations section due now at that seq, a parked one released;
// it notifies "r" on the settings channel. A closed team is team_closed
// before the body; a render that stores nothing writes the result and
// drops the document, so no stand-in at a seq above the act's sends data
// that does not show it (DS3); a row answered is ErrCommandFinished. The
// switch is read again in the act's transaction: off, a row is
// kind_not_accepted before the body, and one delivered again, which waits
// for Cloud whatever the switch, runs.
func TestCloudAct(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	w.marks(t)
	admin, adminSub := w.actor(t, "admin", "admin")
	w.cloud(t, store.CloudOn, ago(121*time.Second))
	conn, err := pgx.ConnectConfig(ctx, w.pool.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }() //nolint:errcheck // a test's listener
	if _, err := conn.Exec(ctx, `LISTEN `+store.ContractSettingsChannel); err != nil {
		t.Fatal(err)
	}
	run := w.cloudCommand(t, admin, adminSub, false)
	w.execOne(t, `INSERT INTO contract_sections (workspace_id, section, due_at, parked_at)
		VALUES ($1, 'installations', clock_timestamp() + interval '1 hour', clock_timestamp())`, w.tenant)
	act, err := w.c.CloudAct(ctx, run, markBody(w.tenant, uuid.New()), markRender(nil))
	ranAct(t, "a release", act, err)
	waitNotice(ctx, t, conn, "r")
	if l, claimed := w.cloudLedger(t, run.ID); l.outcome != store.CommandRan || claimed != store.ProducerWappieCloud {
		t.Fatalf("the ledger: %+v, claimed by %q", l, claimed)
	}
	sections, _, _, _ := w.clock(t)
	var wseq int64
	if err := w.pool.QueryRow(ctx, `SELECT wseq FROM contract_command_wseq WHERE workspace_id = $1 AND producer = 'wappie-cloud'`,
		w.tenant).Scan(&wseq); err != nil || act.Seq != sections || wseq != w.cseq {
		t.Fatalf("the act's seq %d, the clock %d, the wseq memory %d (%v)", act.Seq, sections, wseq, err)
	}
	doc, err := w.c.CloudSectionOf(ctx, w.tenant)
	if err != nil || doc.State != store.CloudSectionStandIn || marksOf(t, doc.Data) != 1 {
		t.Fatalf("the stand-in after the act: %+v %v", doc, err)
	}
	w.cloud(t, store.CloudOn, ago(0))
	if seq, due, parked, ok := w.installations(t); !ok || parked || due > 0 || seq <= act.Seq {
		t.Fatalf("the section after the act and a stand-in: seq %d (act %d), due in %v, parked %v", seq, act.Seq, due, parked)
	}

	// Cloud fresh: the act's document goes as it is.
	again := w.cloudCommand(t, admin, adminSub, false)
	act, err = w.c.CloudAct(ctx, again, markBody(w.tenant, uuid.New()), markRender(nil))
	ranAct(t, "a second release", act, err)
	doc, err = w.c.CloudSectionOf(ctx, w.tenant)
	if err != nil || doc.State != store.CloudSectionDoc || doc.Seq != act.Seq || marksOf(t, doc.Data) != 2 ||
		len(doc.Accepts) != 1 || doc.Accepts[0] != kc.OpLicenceRelease {
		t.Fatalf("the document after the act: %+v %v", doc, err)
	}
	if _, err := w.c.CloudAct(ctx, again, markBody(w.tenant, uuid.New()), markRender(nil)); !errors.Is(err, store.ErrCommandFinished) {
		t.Fatalf("the act again: %v", err)
	}

	closed := w.cloudCommand(t, admin, adminSub, false)
	w.execOne(t, `UPDATE contract_workspaces SET status = 'closed' WHERE workspace_id = $1`, w.tenant)
	act, err = w.c.CloudAct(ctx, closed, func(context.Context, pgx.Tx) (store.CommandResult, error) {
		t.Fatal("the body ran in a closed team")
		return store.CommandResult{}, nil
	}, markRender(nil))
	refusedWith(t, "a closed team", act, err, kc.CodeTeamClosed)
	w.execOne(t, `UPDATE contract_workspaces SET status = 'open' WHERE workspace_id = $1`, w.tenant)

	kept := w.cloudCommand(t, admin, adminSub, false)
	act, err = w.c.CloudAct(ctx, kept, markBody(w.tenant, uuid.New()), func(context.Context, pgx.Tx, uuid.UUID) (store.CloudSection, error) {
		return store.CloudSection{}, store.ErrCloudNoDocument
	})
	ranAct(t, "a release whose document is not stored", act, err)
	doc, err = w.c.CloudSectionOf(ctx, w.tenant)
	if err != nil || doc.State != store.CloudSectionNone {
		t.Fatalf("Cloud fresh, after an act that stored no document: %+v %v", doc, err)
	}
	w.cloud(t, store.CloudOn, ago(121*time.Second))
	doc, err = w.c.CloudSectionOf(ctx, w.tenant)
	if err != nil || doc.State != store.CloudSectionNone {
		t.Fatalf("Cloud stale, after an act that stored no document: a stand-in %+v %v, the act at %d", doc, err, act.Seq)
	}
	if _, _, err := w.c.MeasureCloudSection(ctx, w.tenant, markRender(nil)); err != nil {
		t.Fatal(err)
	}
	doc, err = w.c.CloudSectionOf(ctx, w.tenant)
	if err != nil || doc.State != store.CloudSectionStandIn || doc.Seq <= act.Seq || marksOf(t, doc.Data) != 3 {
		t.Fatalf("Cloud stale, measured again: %+v %v, the act at %d", doc, err, act.Seq)
	}

	// The switch off, read in the act's transaction.
	w.cloud(t, store.CloudOff, ago(0))
	off := w.cloudCommand(t, admin, adminSub, false)
	act, err = w.c.CloudAct(ctx, off, func(context.Context, pgx.Tx) (store.CommandResult, error) {
		t.Fatal("the body ran with Cloud off")
		return store.CommandResult{}, nil
	}, markRender(nil))
	refusedWith(t, "Cloud off", act, err, kc.CodeKindNotAccepted)
	if l, claimed := w.cloudLedger(t, off.ID); l.outcome != store.CommandRefused || claimed != store.ProducerWappieCloud {
		t.Fatalf("the ledger, Cloud off: %+v, claimed by %q", l, claimed)
	}
	waiting := w.cloudCommand(t, admin, adminSub, true)
	act, err = w.c.CloudAct(ctx, waiting, markBody(w.tenant, uuid.New()), markRender(nil))
	ranAct(t, "a row delivered again, Cloud off", act, err)
}

// TestCloudRefusal: the leader never answers a row while Cloud is fresh,
// nor one delivered again (ErrCloudCommandWaits, an ErrCommandFinished,
// and nothing written); Cloud stale, it answers kind_not_accepted at the
// judged seq, claimed for wappie, with the installations section due now,
// and Cloud's act then finds the row answered. Cloud refuses whatever its
// freshness. Neither side refuses a Wappie row.
func TestCloudRefusal(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	w.marks(t)
	admin, adminSub := w.actor(t, "admin", "admin")
	kna := store.CommandResult{Code: store.CommandKindNotAccepted}
	run := w.cloudCommand(t, admin, adminSub, false)
	w.cloud(t, store.CloudOn, ago(0))
	err := w.c.RefuseCloudCommand(ctx, run.ID, kna, store.ProducerWappie)
	if !errors.Is(err, store.ErrCloudCommandWaits) || !errors.Is(err, store.ErrCommandFinished) {
		t.Fatalf("the leader, Cloud fresh: %v", err)
	}
	if l, claimed := w.cloudLedger(t, run.ID); l.outcome != "" || claimed != "" {
		t.Fatalf("a refusal that waits wrote %+v, claimed by %q", l, claimed)
	}
	w.execOne(t, `UPDATE contract_commands SET again = true WHERE id = $1`, run.ID)
	w.cloud(t, store.CloudOff, nil)
	if err := w.c.RefuseCloudCommand(ctx, run.ID, kna, store.ProducerWappie); !errors.Is(err, store.ErrCloudCommandWaits) {
		t.Fatalf("the leader, delivered again: %v", err)
	}
	w.execOne(t, `UPDATE contract_commands SET again = false WHERE id = $1`, run.ID)
	if err := w.c.RefuseCloudCommand(ctx, run.ID, kna, store.ProducerWappie); err != nil {
		t.Fatalf("the leader, Cloud off: %v", err)
	}
	sections, snapshot, _, _ := w.clock(t)
	l, claimed := w.cloudLedger(t, run.ID)
	if l.outcome != store.CommandRefused || l.code != store.CommandKindNotAccepted || claimed != store.ProducerWappie || l.seq == nil ||
		*l.seq != max(sections, snapshot) {
		t.Fatalf("the leader's refusal: %+v at %v, claimed by %q (clock %d, %d)", l, l.seq, claimed, sections, snapshot)
	}
	if _, due, _, ok := w.installations(t); !ok || due > 0 {
		t.Fatalf("the installations section after a refusal: %v, due in %v", ok, due)
	}
	if _, err := w.c.CloudAct(ctx, run, markBody(w.tenant, uuid.New()), markRender(nil)); !errors.Is(err, store.ErrCommandFinished) {
		t.Fatalf("Cloud's act after the leader's refusal: %v", err)
	}
	if err := w.c.RefuseCloudCommand(ctx, run.ID, kna, store.ProducerWappieCloud); !errors.Is(err, store.ErrCommandFinished) {
		t.Fatalf("Cloud's refusal after the leader's: %v", err)
	}

	ours := w.cloudCommand(t, admin, adminSub, false)
	w.cloud(t, store.CloudOn, ago(0))
	if err := w.c.RefuseCloudCommand(ctx, ours.ID, store.CommandResult{Code: kc.CodeNotFound}, store.ProducerWappieCloud); err != nil {
		t.Fatalf("Cloud's refusal, Cloud fresh: %v", err)
	}
	if l, claimed := w.cloudLedger(t, ours.ID); l.code != kc.CodeNotFound || claimed != store.ProducerWappieCloud {
		t.Fatalf("Cloud's refusal: %+v, claimed by %q", l, claimed)
	}
	rename := w.command(t, kc.OpItemRename, admin, adminSub)
	for _, by := range []string{store.ProducerWappie, store.ProducerWappieCloud} {
		if err := w.c.RefuseCloudCommand(ctx, rename.ID, kna, by); !errors.Is(err, store.ErrNotCloudCommand) {
			t.Fatalf("a Wappie row refused by %s: %v", by, err)
		}
	}
}

// TestCloudClaimRace: Cloud's act and the leader's refusal of the same
// row, at once, 100 times, Cloud stale: exactly one answers each row, the
// other finds it answered; with ran the act's write exists, with
// kind_not_accepted it does not.
func TestCloudClaimRace(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	w.marks(t)
	admin, adminSub := w.actor(t, "admin", "admin")
	w.cloud(t, store.CloudOn, ago(121*time.Second))
	ran, refused := 0, 0
	for i := range 100 {
		run := w.cloudCommand(t, admin, adminSub, false)
		mark := uuid.New()
		var actErr, refuseErr error
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Go(func() {
			<-start
			// The refusal reads the row before it takes the record: the act
			// starts a little later in two rounds of three, so both win.
			time.Sleep(time.Duration(i%3) * time.Millisecond)
			_, actErr = w.c.CloudAct(ctx, run, markBody(w.tenant, mark), markRender(nil))
		})
		wg.Go(func() {
			<-start
			refuseErr = w.c.RefuseCloudCommand(ctx, run.ID, store.CommandResult{Code: store.CommandKindNotAccepted}, store.ProducerWappie)
		})
		close(start)
		wg.Wait()
		if (actErr == nil) == (refuseErr == nil) || (actErr != nil && !errors.Is(actErr, store.ErrCommandFinished)) ||
			(refuseErr != nil && !errors.Is(refuseErr, store.ErrCommandFinished)) {
			t.Fatalf("round %d: the act %v, the refusal %v; want exactly one", i, actErr, refuseErr)
		}
		l, claimed := w.cloudLedger(t, run.ID)
		var marked bool
		if err := w.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM cloud_marks WHERE id = $1)`, mark).Scan(&marked); err != nil {
			t.Fatal(err)
		}
		switch {
		case actErr == nil && l.outcome == store.CommandRan && claimed == store.ProducerWappieCloud && marked:
			ran++
		case refuseErr == nil && l.code == store.CommandKindNotAccepted && claimed == store.ProducerWappie && !marked:
			refused++
		default:
			t.Fatalf("round %d: %+v, claimed by %q, marked %v (act %v, refusal %v)", i, l, claimed, marked, actErr, refuseErr)
		}
	}
	t.Logf("%d ran, %d refused", ran, refused)
}

// TestCloudDS3: Cloud's acts at the same time as Cloud's measurements and
// the leader's stand-ins of one workspace: every document at or above an
// act's result's seq shows the act, and every one below it does not.
func TestCloudDS3(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	w.marks(t)
	admin, adminSub := w.actor(t, "admin", "admin")
	// On (Cloud's acts run and it measures) but stale (the leader's
	// stand-ins go).
	w.cloud(t, store.CloudOn, ago(121*time.Second))
	if _, _, err := w.c.MeasureCloudSection(ctx, w.tenant, markRender(nil)); err != nil {
		t.Fatal(err)
	}
	type seen struct {
		seq   int64
		marks int
		data  []byte
		what  string
	}
	var mu sync.Mutex
	var docs []seen
	type acted struct {
		seq   int64
		marks int
	}
	var acts []acted
	for round := range 40 {
		run := w.cloudCommand(t, admin, adminSub, false)
		var wg sync.WaitGroup
		start := make(chan struct{})
		errs := make(chan error, 6)
		wg.Go(func() {
			<-start
			var n int
			act, err := w.c.CloudAct(ctx, run, markBody(w.tenant, uuid.New()), markRender(&n))
			if err != nil {
				errs <- fmt.Errorf("round %d, the act: %w", round, err)
				return
			}
			mu.Lock()
			acts = append(acts, acted{seq: act.Seq, marks: n})
			docs = append(docs, seen{seq: act.Seq, marks: n, what: "the act's"})
			mu.Unlock()
		})
		for range 2 {
			wg.Go(func() {
				<-start
				var n int
				m, ok, err := w.c.MeasureCloudSection(ctx, w.tenant, markRender(&n))
				if sqlState(err) == "40001" {
					return
				}
				if err != nil || !ok {
					errs <- fmt.Errorf("round %d, a measurement: %v %w", round, ok, err)
					return
				}
				mu.Lock()
				docs = append(docs, seen{seq: m.Seq, marks: n, what: "a measurement"})
				mu.Unlock()
			})
			wg.Go(func() {
				<-start
				doc, err := w.c.CloudSectionOf(ctx, w.tenant)
				if err != nil || doc.State != store.CloudSectionStandIn {
					errs <- fmt.Errorf("round %d, a stand-in: %+v %w", round, doc.State, err)
					return
				}
				mu.Lock()
				docs = append(docs, seen{seq: doc.Seq, marks: -1, data: doc.Data, what: "a stand-in"})
				mu.Unlock()
			})
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
	}
	for i, d := range docs {
		if d.data != nil {
			docs[i].marks = marksOf(t, d.data)
		}
	}
	for _, a := range acts {
		for _, d := range docs {
			if d.seq >= a.seq && d.marks < a.marks {
				t.Fatalf("%s at %d shows %d marks; the act at %d made %d", d.what, d.seq, d.marks, a.seq, a.marks)
			}
			if d.seq < a.seq && d.marks >= a.marks {
				t.Fatalf("%s at %d shows %d marks, before the act at %d that made %d", d.what, d.seq, d.marks, a.seq, a.marks)
			}
		}
	}
}

// TestCloudStandIn: with no Cloud document nothing goes, Cloud fresh or
// not, and no seq is taken. Cloud stale, the stand-in carries Cloud's last
// data, truncated and measured_at with accepts [], at a seq above Cloud's
// document, which the section takes; Cloud fresh again, its document
// below the stand-in waits (and Cloud is told to measure) until its next
// measurement, which outranks the stand-in.
func TestCloudStandIn(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	state := func(what string, want store.CloudSectionState) store.ContractCloudSection {
		t.Helper()
		doc, err := w.c.CloudSectionOf(ctx, w.tenant)
		if err != nil || doc.State != want {
			t.Fatalf("%s: %+v %v, want %d", what, doc, err, want)
		}
		return doc
	}
	before, _, _, _ := w.clock(t)
	state("no document, Cloud off", store.CloudSectionNone)
	w.cloud(t, store.CloudOn, ago(0))
	state("no document, Cloud fresh", store.CloudSectionNone)
	if after, _, _, _ := w.clock(t); after != before {
		t.Fatalf("no document took a seq: %d, was %d", after, before)
	}

	render := func(context.Context, pgx.Tx, uuid.UUID) (store.CloudSection, error) {
		return store.CloudSection{Truncated: true, Accepts: []string{kc.OpLicenceRelease}, Data: []byte(`{"marks":7}`)}, nil
	}
	m, ok, err := w.c.MeasureCloudSection(ctx, w.tenant, render)
	if err != nil || !ok {
		t.Fatalf("a measurement: %v %v", ok, err)
	}
	doc := state("Cloud fresh", store.CloudSectionDoc)
	if doc.Seq != m.Seq || !doc.Truncated || !doc.MeasuredAt.Equal(m.MeasuredAt) || len(doc.Accepts) != 1 {
		t.Fatalf("Cloud's document: %+v, measured %+v", doc, m)
	}
	w.cloud(t, store.CloudOn, ago(121*time.Second))
	stand := state("Cloud stale", store.CloudSectionStandIn)
	if stand.Seq <= m.Seq || !stand.Truncated || !stand.MeasuredAt.Equal(m.MeasuredAt) || stand.Accepts == nil ||
		len(stand.Accepts) != 0 || string(stand.Data) != `{"marks":7}` {
		t.Fatalf("the stand-in: %+v, Cloud's at %d", stand, m.Seq)
	}
	if seq, _, _, _ := w.installations(t); seq != stand.Seq {
		t.Fatalf("the section's seq %d, the stand-in's %d", seq, stand.Seq)
	}

	conn, err := pgx.ConnectConfig(ctx, w.pool.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }() //nolint:errcheck // a test's listener
	if _, err := conn.Exec(ctx, `LISTEN `+store.ContractSettingsChannel); err != nil {
		t.Fatal(err)
	}
	w.cloud(t, store.CloudOn, ago(0))
	state("Cloud back, its document below the stand-in", store.CloudSectionWait)
	waitNotice(ctx, t, conn, store.CloudMeasurePrefix+w.tenant.String())
	m2, ok, err := w.c.MeasureCloudSection(ctx, w.tenant, render)
	if err != nil || !ok || m2.Seq <= stand.Seq {
		t.Fatalf("Cloud's next measurement: %+v %v %v, the stand-in at %d", m2, ok, err, stand.Seq)
	}
	if doc := state("Cloud back, measured", store.CloudSectionDoc); doc.Seq != m2.Seq {
		t.Fatalf("Cloud's document at %d, measured at %d", doc.Seq, m2.Seq)
	}
	if _, _, err := w.c.MeasureCloudSection(ctx, w.tenant, func(context.Context, pgx.Tx, uuid.UUID) (store.CloudSection, error) {
		return store.CloudSection{}, store.ErrCloudNoDocument
	}); !errors.Is(err, store.ErrCloudNoDocument) {
		t.Fatalf("a measurement that stores nothing: %v", err)
	}
	if doc := state("after a measurement that stored nothing", store.CloudSectionDoc); doc.Seq != m2.Seq {
		t.Fatalf("Cloud's document at %d after a measurement that stored nothing, was %d", doc.Seq, m2.Seq)
	}
	if _, ok, err := w.c.MeasureCloudSection(ctx, uuid.New(), render); err != nil || ok {
		t.Fatalf("a workspace not recorded: %v %v", ok, err)
	}
}

// TestCloudLeaderLooks: what the leader reads of Cloud beside the
// document. CloudFresh is CloudStatus's verdict on the database's clock.
// CloudStaleAt is the heartbeat's 120 s only while an open wappie-cloud
// row waits on a fresh Cloud, neither claimed nor delivered again.
// CloudSectionOf reads the database's clock in every state. SectionDeferred
// puts a section off by compare-and-set on its seq, and never past a due
// time set after the read.
func TestCloudLeaderLooks(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	freshIs := func(what string, want bool) {
		t.Helper()
		if fresh, err := w.c.CloudFresh(ctx); err != nil || fresh != want {
			t.Fatalf("%s: fresh %v %v, want %v", what, fresh, err, want)
		}
	}
	staleAt := func(what string, want bool) (time.Time, time.Duration) {
		t.Helper()
		at, now, ok, err := w.c.CloudStaleAt(ctx)
		if err != nil || ok != want {
			t.Fatalf("%s: stale at %v (now %v) %v %v, want %v", what, at, now, ok, err, want)
		}
		return at, at.Sub(now)
	}
	freshIs("never beat", false)
	w.cloud(t, store.CloudOn, ago(60*time.Second))
	freshIs("60 s ago", true)
	staleAt("no row", false)
	admin, adminSub := w.actor(t, "admin", "admin")
	again := w.cloudCommand(t, admin, adminSub, true)
	staleAt("a row delivered again", false)
	w.execOne(t, `UPDATE contract_commands SET outcome = 'ran', code = NULL, state_seq = 1, result_at = clock_timestamp()
		WHERE id = $1`, again.ID)
	w.cloudCommand(t, admin, adminSub, false)
	st, err := w.c.CloudStatus(ctx)
	if err != nil || st.BeatAt == nil {
		t.Fatalf("the status: %+v %v", st, err)
	}
	if at, left := staleAt("an open row", true); !at.Equal(st.BeatAt.Add(store.CloudFreshFor)) || left <= 0 || left > 60*time.Second {
		t.Fatalf("stale at %v, in %v; the beat at %v, 60 s ago", at, left, st.BeatAt)
	}
	w.cloud(t, store.CloudOn, ago(121*time.Second))
	freshIs("121 s ago", false)
	staleAt("Cloud stale", false)

	none, err := w.c.CloudSectionOf(ctx, w.tenant)
	if err != nil || none.State != store.CloudSectionNone || none.ReadAt.IsZero() {
		t.Fatalf("no document: %+v %v", none, err)
	}
	if _, _, err := w.c.MeasureCloudSection(ctx, w.tenant, staticRender(`{"marks":0}`)); err != nil {
		t.Fatal(err)
	}
	seq, _, _, _ := w.installations(t)
	read, err := w.c.CloudSectionOf(ctx, w.tenant)
	if err != nil || read.State != store.CloudSectionStandIn || read.ReadAt.IsZero() || read.Seq <= seq {
		t.Fatalf("the stand-in: %+v %v, Cloud's at %d", read, err, seq)
	}
	defer1 := func(what string, seq int64, at time.Time, want bool) {
		t.Helper()
		_, before, _, _ := w.installations(t)
		if err := w.c.SectionDeferred(context.Background(), w.tenant, store.SectionInstallations, seq, at, time.Hour); err != nil {
			t.Fatal(err)
		}
		_, after, _, _ := w.installations(t)
		if moved := after > 50*time.Minute; moved != want || !want && after > before+time.Second {
			t.Fatalf("%s: due in %v, was %v; want put off %v", what, after, before, want)
		}
	}
	w.execOne(t, `UPDATE contract_sections SET due_at = clock_timestamp() WHERE workspace_id = $1 AND section = 'installations'`, w.tenant)
	defer1("another seq", read.Seq-1, read.ReadAt, false)
	defer1("due again after the read", read.Seq, read.ReadAt.Add(-time.Second), false)
	defer1("as read", read.Seq, read.ReadAt.Add(time.Second), true)
}

// TestCloudMeasureOff: while the switch is off, a measurement measures and
// stores nothing (ErrCloudOff): no document, no seq taken, no
// installations section, so no stand-in goes before Cloud is first turned
// on. Once on, it stores; after a switch off the last document stays, and
// the leader's stand-in carries it.
func TestCloudMeasureOff(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	before, _, _, _ := w.clock(t)
	for _, beat := range []*time.Duration{nil, ago(0)} {
		w.cloud(t, store.CloudOff, beat)
		m, ok, err := w.c.MeasureCloudSection(ctx, w.tenant, staticRender(`{"marks":1}`))
		if !errors.Is(err, store.ErrCloudOff) || ok || m.Seq != 0 {
			t.Fatalf("a measurement while off (beat %v): %+v %v %v", beat, m, ok, err)
		}
	}
	if after, _, _, _ := w.clock(t); after != before {
		t.Fatalf("a measurement while off took a seq: %d, was %d", after, before)
	}
	if _, _, _, ok := w.installations(t); ok {
		t.Fatal("a measurement while off made an installations section")
	}
	var docs int
	if err := w.pool.QueryRow(ctx, `SELECT count(*) FROM contract_cloud_sections`).Scan(&docs); err != nil || docs != 0 {
		t.Fatalf("documents while off: %d %v", docs, err)
	}
	if doc, err := w.c.CloudSectionOf(ctx, w.tenant); err != nil || doc.State != store.CloudSectionNone {
		t.Fatalf("the leader while off, never on: %+v %v", doc, err)
	}

	w.cloud(t, store.CloudOn, ago(0))
	m, ok, err := w.c.MeasureCloudSection(ctx, w.tenant, staticRender(`{"marks":2}`))
	if err != nil || !ok {
		t.Fatalf("a measurement while on: %v %v", ok, err)
	}
	w.cloud(t, store.CloudOff, ago(0))
	if _, _, err := w.c.MeasureCloudSection(ctx, w.tenant, staticRender(`{"marks":3}`)); !errors.Is(err, store.ErrCloudOff) {
		t.Fatalf("a measurement after a switch off: %v", err)
	}
	stand, err := w.c.CloudSectionOf(ctx, w.tenant)
	if err != nil || stand.State != store.CloudSectionStandIn || stand.Seq <= m.Seq || string(stand.Data) != `{"marks":2}` {
		t.Fatalf("the stand-in after a switch off: %+v %v, measured at %d", stand, err, m.Seq)
	}
}

// TestCloudRefusalDeliveredAgain: Cloud judged a row before it was
// delivered again; its refusal reads again as the claim sees it. A retry
// for the kind (memberships_behind, kind_not_accepted of a tightening,
// rate_limited) waits (ErrCloudCommandWaits, nothing written, no claim);
// a final code is written.
func TestCloudRefusalDeliveredAgain(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	admin, adminSub := w.actor(t, "admin", "admin")
	w.cloud(t, store.CloudOn, ago(0))
	run := w.cloudCommand(t, admin, adminSub, false)
	w.execOne(t, `UPDATE contract_commands SET again = true WHERE id = $1`, run.ID)
	for _, r := range []store.CommandResult{
		{Code: kc.CodeMembershipsBehind, RetryAfter: store.CloudBehindRetry},
		{Code: store.CommandKindNotAccepted},
		{Code: store.CommandRateLimited, RetryAfter: store.CommandStuckRetryAfter},
	} {
		err := w.c.RefuseCloudCommand(ctx, run.ID, r, store.ProducerWappieCloud)
		if !errors.Is(err, store.ErrCloudCommandWaits) {
			t.Fatalf("Cloud's %s for a row delivered again: %v", r.Code, err)
		}
		if l, claimed := w.cloudLedger(t, run.ID); l.outcome != "" || claimed != "" {
			t.Fatalf("Cloud's %s that waits wrote %+v, claimed by %q", r.Code, l, claimed)
		}
	}
	if err := w.c.RefuseCloudCommand(ctx, run.ID, store.CommandResult{Code: kc.CodeNotFound}, store.ProducerWappieCloud); err != nil {
		t.Fatalf("Cloud's not_found for a row delivered again: %v", err)
	}
	if l, claimed := w.cloudLedger(t, run.ID); l.code != kc.CodeNotFound || claimed != store.ProducerWappieCloud {
		t.Fatalf("Cloud's final refusal: %+v, claimed by %q", l, claimed)
	}
}
