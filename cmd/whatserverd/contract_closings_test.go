package main

import (
	"bytes"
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

	"whatserver2/internal/blob"
	"whatserver2/internal/config"
	"whatserver2/internal/ledger"
	"whatserver2/internal/mailer"
	"whatserver2/internal/membership"
	"whatserver2/internal/store"
)

// The closings' commands (docs/contract.md, "Closing an account"), run as an
// operator runs them over closings that went through the real steps.

// bucketFiles is a bucket of these keys, or one that cannot be read.
type bucketFiles struct {
	keys []string
	err  error
}

func (b bucketFiles) List(_ context.Context, prefix, _ string, fn func(blob.ObjectInfo) error) error {
	for _, k := range b.keys {
		if strings.HasPrefix(k, prefix) {
			if err := fn(blob.ObjectInfo{Key: k}); err != nil {
				return err
			}
		}
	}
	return b.err
}

// closer is a reader whose p closes their account: p has two linked numbers
// of their own, and alone reads one of the team's.
type closer struct {
	*reader
	tools closingTools
	own   []uuid.UUID
}

func newCloser(t *testing.T) *closer {
	t.Helper()
	w := &closer{reader: newReader(t), tools: closingTools{files: bucketFiles{}}}
	for range 2 {
		w.own = append(w.own, w.linked(t))
	}
	slices.SortFunc(w.own, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	w.enforce(t)
	return w
}

func (w *closer) linked(t *testing.T) uuid.UUID {
	t.Helper()
	d := w.number(t, w.p.user, w.p)
	w.exec(t, w.p.user, `UPDATE devices SET last_connected_at = clock_timestamp() WHERE id = $1`, d)
	return d
}

// seen has the platform close p's account, first seen ago.
func (w *closer) seen(t *testing.T, ago string) {
	t.Helper()
	at := w.now(t)
	w.put(t, w.p, "closed", &at)
	w.apply(t, w.p)
	w.shift(t, ago)
}

// shift puts the closing's days, and its answers, ago before now.
func (w *closer) shift(t *testing.T, ago string) {
	t.Helper()
	execSQL(t, w.pool, `UPDATE contract_closings SET seen_at = seen_at - $1::interval, confirmed_at = confirmed_at - $1::interval,
		purge_due_at = purge_due_at - $1::interval, approved_at = approved_at - $1::interval, canceled_at = canceled_at - $1::interval,
		forgotten_at = forgotten_at - $1::interval`, ago)
}

// answersAgain is the platform's same answer about p, now.
func (w *closer) answersAgain(t *testing.T) {
	t.Helper()
	w.answer(t, w.last[w.p.sub])
}

// waits is a closing of p confirmed and waiting for its approval.
func (w *closer) waits(t *testing.T, ago string) {
	t.Helper()
	w.seen(t, ago)
	w.answersAgain(t)
	w.steps(t)
}

// steps deletes p's numbers and confirms the closing, as the leader does.
func (w *closer) steps(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	for {
		r, err := w.c.ExcludeClosingNumber(ctx, w.p.sub)
		if err != nil {
			t.Fatal(err)
		}
		if r.Number == nil {
			break
		}
	}
	if _, err := w.c.ConfirmClosing(ctx, w.p.sub); err != nil {
		t.Fatal(err)
	}
}

// asked has the platform answer each ask about p with the document it last
// sent, until the test ends.
func (w *closer) asked(t *testing.T) {
	t.Helper()
	w.answering(t, func(payload string) {
		if payload != membership.AskFor(w.p.sub) {
			return
		}
		if _, err := w.c.StoreDocuments(context.Background(), store.ContractAnswer, w.last[w.p.sub]); err != nil {
			t.Error(err)
		}
	})
}

func answerWait(t *testing.T, d time.Duration) {
	t.Helper()
	old := releaseAnswerWait
	t.Cleanup(func() { releaseAnswerWait = old })
	releaseAnswerWait = d
}

func (w *closer) purge(t *testing.T, device uuid.UUID) {
	t.Helper()
	if res, err := store.PurgeDevice(context.Background(), w.pool, w.p.user, device, nil, store.PurgeOptions{}); err != nil || !res.Final {
		t.Fatalf("the purge of %s: %+v %v", device, res, err)
	}
}

// says runs contract closings line, which must exit with want and say each
// of parts.
func (w *closer) says(t *testing.T, want int, line string, parts ...string) string {
	t.Helper()
	var out bytes.Buffer
	run, err := closingsArgs(strings.Fields(line))
	if err == nil {
		err = run(context.Background(), w.c, w.tools, &out)
	}
	if err != nil {
		out.WriteString(err.Error() + "\n")
	}
	if got := exitStatus(err); got != want {
		t.Fatalf("contract closings %s: exit %d, want %d:\n%s", line, got, want, out.String())
	}
	for _, p := range parts {
		if !strings.Contains(out.String(), p) {
			t.Fatalf("contract closings %s does not say %q:\n%s", line, p, out.String())
		}
	}
	return out.String()
}

// no is says with exit 3, the refusal last, and nothing changed.
func (w *closer) no(t *testing.T, line, refusal string, parts ...string) {
	t.Helper()
	before := w.rows(t)
	act, _, _ := strings.Cut(line, " ")
	if out := w.says(t, exitRefused, line, parts...); !strings.HasSuffix(out, "contract closings "+act+": "+refusal+"\n") {
		t.Fatalf("contract closings %s does not end with %q:\n%s", line, refusal, out)
	}
	if w.rows(t) != before {
		t.Fatalf("contract closings %s was refused and changed a row", line)
	}
}

// rows is state with the closings.
func (w *closer) rows(t *testing.T) string {
	t.Helper()
	var s string
	if err := w.pool.QueryRow(context.Background(), `SELECT coalesce(string_agg(x::text, E'\n' ORDER BY sub), '') FROM contract_closings x`).Scan(&s); err != nil {
		t.Fatal(err)
	}
	// An answer of the platform's is no change of the command's.
	var kept []string
	for _, line := range strings.Split(w.state(t), "\n") {
		if !strings.HasPrefix(line, "contract_accounts ") {
			kept = append(kept, line)
		}
	}
	return s + "\n" + strings.Join(kept, "\n")
}

// excluded runs sql with deleted numbers in reach, which only the tables'
// owner has with their policies lifted.
func (w *closer) excluded(t *testing.T, sql string, args ...any) {
	t.Helper()
	execSQL(t, w.pool, `ALTER TABLE devices DISABLE ROW LEVEL SECURITY`)
	execSQL(t, w.pool, sql, args...)
	execSQL(t, w.pool, `ALTER TABLE devices ENABLE ROW LEVEL SECURITY; ALTER TABLE devices FORCE ROW LEVEL SECURITY`)
}

// numbers counts p's own numbers of which where holds, deleted ones too.
func (w *closer) numbers(t *testing.T, where string) (n int) {
	t.Helper()
	w.in(t, w.p.user, func(tx pgx.Tx) error {
		if _, err := tx.Exec(context.Background(), `SELECT set_config('app.device_quarantine', 'on', true)`); err != nil {
			return err
		}
		return tx.QueryRow(context.Background(), `SELECT count(*) FROM devices WHERE `+where).Scan(&n)
	})
	return n
}

// TestClosingsList: each state by ids, dates and days, what holds it below
// enforce, a closed document with no record, and numbers held with none.
func TestClosingsList(t *testing.T) {
	w := newCloser(t)
	if out := w.says(t, 0, ""); out != "no closing\n" {
		t.Fatalf("with none: %q", out)
	}
	w.observe(t)
	at := w.now(t)
	w.put(t, w.p, "closed", &at)
	line := fmt.Sprintf("closing sub=%s user=%s workspace=%s state=", w.p.sub, w.p.user, w.p.user)
	w.says(t, 0, "", line+"not_recorded seen=", "numbers=0 purged=0 purge_due=none days_left=30 answered=", "\non hold: mode observe\n")
	w.enforce(t)
	w.apply(t, w.p)
	if out := w.says(t, 0, "", line+"seen seen="); strings.Contains(out, "on hold") {
		t.Fatalf("at enforce:\n%s", out)
	}
	w.shift(t, "3 days 1 hour")
	w.answersAgain(t)
	w.steps(t)
	w.says(t, 0, "", line+"waiting seen=3d ago numbers=2 purged=0 purge_due="+stamp(w.now(t).Add(25 * 24 * time.Hour).Add(-time.Hour))[:10], " days_left=27 answered=0s ago")
	w.shift(t, "27 days")
	w.says(t, 0, "", " days_left=0 ")

	w.says(t, 0, "cancel "+w.p.sub.String()+" -by ana")
	w.says(t, 0, "", line+"cancelled", "days_left=0")
	execSQL(t, w.pool, `UPDATE contract_closings SET canceled_at = NULL, canceled_by = NULL, approved_at = confirmed_at, approved_by = 'ana',
		forgotten_at = clock_timestamp(), unsubscribed_at = clock_timestamp(), user_id = NULL, personal_workspace = NULL`)
	if out := w.says(t, 0, ""); strings.Contains(out, w.p.sub.String()) {
		t.Fatalf("a closing done, without -all:\n%s", out)
	}
	if out := w.says(t, 0, "-all", "user=none workspace=none state=done"); strings.Contains(out, "days_left") {
		t.Fatalf("done, with days left:\n%s", out)
	}

	execSQL(t, w.pool, `DELETE FROM contract_closings`)
	w.excluded(t, `UPDATE devices SET deleted_at = clock_timestamp(), purge_after = $1 WHERE id = ANY ($2)`, store.ClosingHoldDate, w.own)
	w.excluded(t, `UPDATE devices SET purge_started_at = clock_timestamp() WHERE id = $1`, w.own[1])
	whose := w.p.user.String() + " sub=" + w.p.sub.String()
	w.says(t, 0, "", "held with no closing: workspace="+whose+" numbers="+w.own[0].String()+"\n",
		"half purged, with no closing: workspace="+whose+" numbers="+w.own[1].String()+"\n", "  the closing is still to be recorded\n")
	// The platform says closed, and the next apply records it: nothing to
	// cancel or to take up again yet, and no "no such closing".
	const notYet = "the platform says closed, and no closing is recorded yet; nothing changed"
	w.no(t, "cancel "+w.p.sub.String()+" -by ana", notYet)
	w.no(t, "restart "+w.p.sub.String()+" -by ana", notYet)
	w.put(t, w.p, "active", nil)
	w.says(t, 0, "", "  contract closings cancel "+w.p.sub.String()+" -by NAME gives them back\n")
}

// TestClosingsShow: every number with its dates, logout and purge, what each
// team loses, the numbers nobody else can read, the holds, and each blocker,
// the files' included. A bucket that cannot be read is said.
func TestClosingsShow(t *testing.T) {
	w := newCloser(t)
	w.no(t, "show "+uuid.NewString(), "no such closing")
	show := "show " + w.p.sub.String()
	w.exec(t, w.team, `INSERT INTO ai_keychain (id, tenant_id, user_id, provider, label, suffix, envelope)
		VALUES ($1, $2, $3, 'anthropic', 'Chave', 'abcd', '\x01')`, uuid.New(), w.team, w.owner.user)
	w.exec(t, w.team, `WITH k AS (INSERT INTO api_keys (tenant_id, prefix, key_hash, name, created_by) VALUES ($1, 'aaaaaaaa', 'x', 'k', $2) RETURNING id)
		INSERT INTO mcp_connections (tenant_id, request_id, api_key_id, created_by, service_user_id, client_name, redirect_host, device_count, reader_kid, status, expires_at,
			kind, key_mode, consent_version, reader)
		SELECT $1, 'r', id, $2, $3, 'Claude', 'claude.ai', 1, '0123456789abcdef', 'active', clock_timestamp() + interval '1 day', 'content', 'ephemeral', 1, 'dev' FROM k`,
		w.team, w.p.user, w.service(t, w.team).user)
	w.seen(t, "0 days")
	w.says(t, 0, show, "state=seen", "number "+w.own[0].String()+" not deleted yet", "blocker: numbers_left")
	w.answersAgain(t)
	w.steps(t)
	w.excluded(t, `UPDATE devices SET purge_started_at = clock_timestamp(), status = 'offline', status_reason = '',
		wa_leftover = '{"jid":"x","registration_id":1,"attempts":2}' WHERE id = $1`, w.own[1])
	w.tools.files = bucketFiles{keys: []string{w.p.user.String() + "/a", w.p.user.String() + "/b", w.team.String() + "/c"}}
	h := w.hold(t)
	out := w.says(t, 0, show,
		"state=waiting", "\n  seen ", "\n  confirmed ",
		"number "+w.own[0].String()+" deleted=", " by=closing purge=held logout=", "purge_began=no",
		"logout=\"2 of 3 failed\" purge_began=yes",
		"workspace "+w.team.String()+" loses saved_ai_keys=0 assistants=1 sends=0 usage=0",
		"workspace "+w.team.String()+": nobody else can read 1 number: "+w.device.String(),
		"hold "+h.String()+" workspace="+w.team.String()+" for=strands numbers=1",
		"files: 2 under the workspace's prefix, 2 of them no row names",
		"blocker: not_allowed", "blocker: numbers_left", "blocker: files_left", "blocker: hold_open", " purged=0 ")
	for _, secret := range []string{"Vendas", "@", "Chave", "Claude", "2999-01-01"} {
		if strings.Contains(out, secret) {
			t.Fatalf("show says %q:\n%s", secret, out)
		}
	}
	w.tools.files = bucketFiles{err: errors.New("the bucket's own words")}
	if out := w.says(t, 0, show, "files: the bucket could not be read, so files_left is not known"); strings.Contains(out, "own words") {
		t.Fatalf("show says the bucket's error:\n%s", out)
	}
	w.tools.files = nil
	w.says(t, 0, show, "files: no bucket is configured here, so the account is never deleted", "blocker: files_left")
	w.tools.purgeHeld = true
	w.says(t, 0, show, "blocker: purges_held")
	w.tools.purgeHeld = false
	w.observe(t)
	w.says(t, 0, show, "\non hold: mode observe\n")
}

// TestApproveSaysWhatGoes: without -numbers an approval deletes nothing, and
// names all that would go, in the teams too, before it says how to go on.
func TestApproveSaysWhatGoes(t *testing.T) {
	w := newCloser(t)
	approve := "approve " + w.p.sub.String()
	w.no(t, "approve "+uuid.NewString(), "no such closing")
	w.seen(t, "0 days")
	w.no(t, approve, "not confirmed yet")
	w.answersAgain(t)
	w.steps(t)
	var due time.Time
	if err := w.pool.QueryRow(context.Background(), `SELECT purge_due_at FROM contract_closings`).Scan(&due); err != nil {
		t.Fatal(err)
	}
	w.no(t, approve, "nothing changed; to go on: contract closings "+approve+" -numbers 2 -by NAME",
		fmt.Sprintf("approving closing %s deletes 2 numbers, their history and files, the personal workspace %s and the account %s for good, from %s on; nothing undoes it after that\n",
			w.p.sub, w.p.user, w.p.user, stamp(due)),
		"in teams it deletes 0 assistants the person made, with 0 send records and 0 usage rows\n",
		"nobody else can read 1 number: "+w.device.String(), "blocker: hold_open",
		"the first real run on any account but a test one needs the owner's own yes for this account\n")

	// Billing that lives stops it, and is said with all that goes.
	execSQL(t, w.pool, `CREATE TABLE cloud_stripe_subscriptions (tenant_id uuid, status text)`)
	execSQL(t, w.pool, `INSERT INTO cloud_stripe_subscriptions VALUES ($1, 'active')`, w.p.user)
	w.no(t, approve, "a subscription, checkout or billing event is live in "+w.p.user.String()+": cloud_stripe_subscriptions",
		"deletes 2 numbers", "blocker: billing_live")
	w.no(t, approve+" -numbers 2 -by ana", "a subscription, checkout or billing event is live in "+w.p.user.String()+": cloud_stripe_subscriptions")
	execSQL(t, w.pool, `DROP TABLE cloud_stripe_subscriptions`)

	w.observe(t)
	w.no(t, approve, "the mode is observe; nothing is approved there")
	w.enforce(t)
	w.says(t, 0, "cancel "+w.p.sub.String()+" -by ana")
	w.no(t, approve, "it was cancelled")
}

// TestApproveAsksThePlatform: an approval waits for a new answer. Silence,
// another answer and another count each leave every date as it was; the first
// approver stands.
func TestApproveAsksThePlatform(t *testing.T) {
	w := newCloser(t)
	w.waits(t, "0 days")
	approve := fmt.Sprintf("approve %s -numbers 2 -by ana", w.p.sub)
	answerWait(t, 300*time.Millisecond)
	w.no(t, approve, "no fresh answer from the platform; nothing is purged")
	answerWait(t, 20*time.Second)

	w.asked(t)
	w.no(t, strings.Replace(approve, "-numbers 2", "-numbers 1", 1), "it is 2 numbers, not 1")
	w.tools.purgeHeld = true
	w.says(t, 0, approve, fmt.Sprintf("approved closing %s: 2 numbers are purged from ", w.p.sub),
		fmt.Sprintf(" on; contract closings cancel %s undoes it until each purge begins\n", w.p.sub), "warning: WS_DELETED_NUMBER_PURGE is hold")
	w.tools.purgeHeld = false
	before := w.rows(t)
	for _, again := range []string{strings.Replace(approve, "ana", "bruno", 1), "approve " + w.p.sub.String()} {
		w.says(t, 0, again, "already approved by ana at ", "; nothing changed\n")
	}
	if w.rows(t) != before {
		t.Fatal("a second approval wrote")
	}
	out := w.says(t, 0, strings.Replace(approve, "ana", "bruno", 1)+" -now", "2 numbers are purged from "+stamp(w.now(t))[:10])
	if strings.Contains(out, "warning") {
		t.Fatalf("the purges are on:\n%s", out)
	}
	w.says(t, 0, approve+" -now", "already approved by ana at ")
	if n := w.numbers(t, "deleted_at IS NOT NULL AND purge_after <= clock_timestamp()"); n != 2 {
		t.Fatalf("%d numbers are due", n)
	}
	w.purge(t, w.own[0])
}

// The person is back at the platform between the approval's ask and its
// answer.
func TestApproveAfterTheyCameBack(t *testing.T) {
	w := newCloser(t)
	w.waits(t, "0 days")
	w.next(t, w.p, "active", nil)
	w.asked(t)
	out := w.says(t, exitRefused, fmt.Sprintf("approve %s -numbers 2 -by ana", w.p.sub))
	if !strings.HasSuffix(out, ": the platform now answers something else; nothing is purged\n") {
		t.Fatal(out)
	}
	if n := w.numbers(t, "purge_after = '2999-01-01 00:00:00+00'"); n != 2 {
		t.Fatalf("%d numbers are held back", n)
	}
	var approved int
	if err := w.pool.QueryRow(context.Background(), `SELECT count(*) FROM contract_closings WHERE approved_at IS NOT NULL`).Scan(&approved); err != nil || approved != 0 {
		t.Fatalf("approved %d, %v", approved, err)
	}
}

// TestCancelBringsThemBack: the numbers come back paused and the account is
// enabled, and what does not come back is said; a second one changes nothing.
func TestCancelBringsThemBack(t *testing.T) {
	w := newCloser(t)
	cancel := fmt.Sprintf("cancel %s -by ana", w.p.sub)
	w.no(t, cancel, "no such closing")
	w.waits(t, "0 days")
	w.says(t, 0, cancel,
		fmt.Sprintf("cancelled closing %s: 2 numbers are back, paused; account %s is enabled\n", w.p.sub, w.p.user),
		"sessions, API keys, assistants, AI connections and team places do not come back; a number already logged out must be linked again\n",
		"the platform still says closed: the person cannot sign in through it until it says active\n")
	if n := w.numbers(t, "paused AND deleted_at IS NULL"); n != 2 {
		t.Fatalf("%d numbers are back", n)
	}
	before := w.rows(t)
	w.says(t, 0, strings.Replace(cancel, "ana", "bruno", 1), "already cancelled by ana at ", "; nothing changed\n")
	if w.rows(t) != before {
		t.Fatal("a second cancel wrote")
	}

	restart := fmt.Sprintf("restart %s -by ana", w.p.sub)
	w.shift(t, "20 days")
	w.says(t, 0, restart, "restarted closing "+w.p.sub.String()+", first seen "+stamp(w.now(t).Add(-20 * 24 * time.Hour))[:10], "needs a new approval")
	w.says(t, 0, "", "state=seen seen=20d ago")
	w.no(t, "restart "+uuid.NewString()+" -by ana", "no such closing")
	w.put(t, w.p, "active", nil)
	w.no(t, restart, "the platform's document no longer says closed; nothing changed")
}

// TestCancelAfterAPurge: numbers purged, whole or half, stop a cancel until
// -partly saves the rest, and each is named.
func TestCancelAfterAPurge(t *testing.T) {
	w := newCloser(t)
	w.own = append(w.own, w.linked(t))
	w.waits(t, "0 days")
	w.asked(t)
	w.says(t, 0, fmt.Sprintf("approve %s -numbers 3 -by ana -now", w.p.sub))
	w.purge(t, w.own[0])
	w.excluded(t, `UPDATE devices SET purge_started_at = clock_timestamp() WHERE id = $1`, w.own[1])
	cancel := fmt.Sprintf("cancel %s -by ana", w.p.sub)
	w.no(t, cancel, fmt.Sprintf("the purge of 2 numbers began and cannot be undone: %s %s; to save the other 1: add -partly", w.own[1], w.own[0]),
		w.own[0].String()+" purged whole\n", w.own[1].String()+" half purged; it stays so\n")
	w.says(t, 0, "", " numbers=2 purged=1 ")
	w.says(t, 0, "show "+w.p.sub.String(), "  number "+w.own[0].String()+" by=closing purged whole\n")
	w.says(t, 0, cancel+" -partly", ": 1 number are back, paused; account "+w.p.user.String()+" is enabled", w.own[0].String()+" purged whole\n",
		w.own[1].String()+" half purged; it stays so\n")
	w.says(t, 0, "", "half purged, with no closing: workspace="+w.p.user.String()+" sub="+w.p.sub.String()+" numbers="+w.own[1].String())
}

// TestCancelLeavesTheOperatorsDisable: an operator's own disable is not the
// closing's to undo.
func TestCancelLeavesTheOperatorsDisable(t *testing.T) {
	w := newCloser(t)
	w.waits(t, "0 days")
	w.exec(t, w.p.user, `UPDATE users SET disabled_by = 'operator' WHERE id = $1`, w.p.user)
	w.says(t, 0, fmt.Sprintf("cancel %s -by ana", w.p.sub), "account "+w.p.user.String()+" stays as it was",
		"the account stays disabled by an operator: contract account lift\n")
}

// TestAccountLiftSendsAClosingToCancel: at observe too, where the document
// itself would not stop it.
func TestAccountLiftSendsAClosingToCancel(t *testing.T) {
	w := newCloser(t)
	w.waits(t, "0 days")
	w.observe(t)
	w.refuses(t, words("account lift -sub %s -by ana", w.p.sub), "their account is closing; contract closings cancel "+w.p.sub.String()+" undoes that")
}

// TestCheckRollbackExits: 0 while nothing stops the older release, and 3
// with the closing's line once a number has a date.
func TestCheckRollbackExits(t *testing.T) {
	w := newCloser(t)
	none := "no closing stops a rollback\n"
	if out := w.says(t, 0, "-check-rollback"); out != none {
		t.Fatal(out)
	}
	w.waits(t, "0 days")
	if out := w.says(t, 0, "-check-rollback"); out != none {
		t.Fatalf("waiting, at the hold date:\n%s", out)
	}
	w.asked(t)
	w.says(t, 0, fmt.Sprintf("approve %s -numbers 2 -by ana", w.p.sub))
	w.says(t, exitRefused, "-check-rollback", "closing sub="+w.p.sub.String(), "purges 2 numbers of it on a date",
		"contract closings: 1 closings stop a rollback: finish each, or cancel it, first\n")
	w.says(t, 0, fmt.Sprintf("cancel %s -by ana", w.p.sub))
	w.says(t, 0, "-check-rollback", "closing sub="+w.p.sub.String(), "cancelled: the older release disables the account again", none)
}

// TestClosingsArguments: 2 for a line no command takes, before anything is
// opened.
func TestClosingsArguments(t *testing.T) {
	id := uuid.NewString()
	for _, line := range []string{"extra", "-open", "show", "show x", "show " + uuid.Nil.String(), "show " + id + " -all", "approve", "approve " + id + " -by ana",
		"approve " + id + " -now", "approve " + id + " -numbers 2", "approve " + id + " -numbers -2 -by ana", "approve " + id + " -numbers 2 -by ana@example.com",
		"approve " + id + " -numbers two -by ana", "cancel " + id, "cancel " + id + " -partly", "cancel " + id + " -now -by ana", "restart " + id, "restart -by ana"} {
		if err := contractCommand(append([]string{"closings"}, strings.Fields(line)...), &bytes.Buffer{}); exitStatus(err) != exitUsage || errors.As(err, new(usageError)) {
			t.Errorf("contract closings %s: %v, exit %d", line, err, exitStatus(err))
		}
	}
	for _, args := range [][]string{nil, {"x"}, {id, id}, {uuid.Nil.String()}} {
		if err := contractCommand(append([]string{"snapshot"}, args...), &bytes.Buffer{}); exitStatus(err) != exitUsage {
			t.Errorf("contract snapshot %v: %v", args, err)
		}
	}
}

// A failure is exit 1, never a refusal that says nothing changed.
func TestClosingsFailures(t *testing.T) {
	w := newCloser(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	id := w.p.sub.String()
	for _, line := range []string{"", "-check-rollback", "show " + id, "approve " + id, "approve " + id + " -numbers 0 -by ana", "cancel " + id + " -by ana", "restart " + id + " -by ana"} {
		run, err := closingsArgs(strings.Fields(line))
		if err != nil {
			t.Fatal(err)
		}
		if err := run(ctx, w.c, w.tools, &bytes.Buffer{}); exitStatus(err) != 1 {
			t.Errorf("contract closings %s that fails: %v, exit %d", line, err, exitStatus(err))
		}
	}
}

// TestClosingsWithTheServerStopped: the command line itself, with the
// database alone.
func TestClosingsWithTheServerStopped(t *testing.T) {
	w := newCloser(t)
	w.waits(t, "0 days")
	commandEnv(t, w.pool, t.TempDir()+"/ledger")
	for _, line := range []string{"closings", "closings -all", "closings -check-rollback", "closings show " + w.p.sub.String(),
		"closings cancel " + w.p.sub.String() + " -by ana", "closings restart " + w.p.sub.String() + " -by ana", "snapshot " + w.team.String(),
		"holds -sub " + w.p.sub.String()} {
		var out bytes.Buffer
		if err := contractCommand(strings.Fields(line), &out); err != nil {
			t.Fatalf("contract %s: %v\n%s", line, err, out.String())
		}
	}
}

// TestSnapshotIsDueAtOnce: one workspace's alone, stamped anew even when it
// is due already, so that one measured before is not the last.
func TestSnapshotIsDueAtOnce(t *testing.T) {
	w := newReader(t)
	due := func(id uuid.UUID) (at time.Time) {
		t.Helper()
		if err := w.pool.QueryRow(context.Background(), `SELECT snapshot_due_at FROM contract_workspaces WHERE workspace_id = $1`, id).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	snapshot := words("snapshot %s", w.team)
	for _, was := range []string{"50 minutes", "-1 minute"} {
		execSQL(t, w.pool, `UPDATE contract_workspaces SET snapshot_due_at = clock_timestamp() + $1::interval, snapshot_tries = 3`, was)
		before, other := w.now(t), due(w.p.user)
		out := w.does(t, 0, snapshot, "snapshot of workspace "+w.team.String()+" is due since ")
		at := due(w.team)
		if at.Before(before) || at.After(w.now(t)) || !strings.Contains(out, " since "+at.UTC().Format(time.RFC3339Nano)+":") {
			t.Fatalf("due at %s, asked after %s:\n%s", at, before, out)
		}
		if !due(w.p.user).Equal(other) {
			t.Fatal("another workspace's moved")
		}
	}
	w.refuses(t, words("snapshot %s", uuid.New()), "no such platform workspace")
	execSQL(t, w.pool, `UPDATE contract_workspaces SET parked_at = clock_timestamp()`)
	w.refuses(t, snapshot, "is parked since ")
	execSQL(t, w.pool, `UPDATE contract_workspaces SET parked_at = NULL`)
	if _, err := w.c.SetMode(context.Background(), store.ContractOff); err != nil {
		t.Fatal(err)
	}
	w.refuses(t, snapshot, "the contract is off: no snapshot is sent")
}

// TestHoldsOfOnePerson: -sub lists that person's holds alone, and says so
// when none is open, and the mode when it holds nothing.
func TestHoldsOfOnePerson(t *testing.T) {
	w, h := removedReader(t)
	none := func(p opPerson) string { return "no open hold for sub " + p.sub.String() + "\n" }
	ofP, ofOwner := words("holds -sub %s", w.p.sub), words("holds -sub %s", w.owner.sub)
	if out := w.does(t, 0, ofP, "hold "+h.String()+" ", " sub="+w.p.sub.String()+" "); strings.Contains(out, "no open hold") || strings.Contains(out, "the mode") {
		t.Fatalf("their open hold:\n%s", out)
	}
	if out := w.does(t, 0, ofOwner); out != none(w.owner) {
		t.Fatalf("another's: %q", out)
	}
	w.observe(t)
	w.does(t, 0, ofOwner, none(w.owner), "the mode is observe: no document is applied, so none holds a removal\n")
	w.does(t, 0, ofP, "hold "+h.String(), "the mode is observe")
	w.does(t, 0, words("holds lift %s -by ana", h))
	w.enforce(t)
	if out := w.does(t, 0, ofP); out != none(w.p) {
		t.Fatalf("ended: %q", out)
	}
	w.does(t, 0, append(ofP, "-all"), "hold "+h.String(), " as=returned", none(w.p))
	w.does(t, 0, append(ofOwner, "-all"), none(w.owner))
	w.does(t, exitUsage, words("holds -sub x"))
}

// finds runs status --check, which must say line of the closings and find
// exactly want of them, each whole.
func (w *closer) finds(t *testing.T, what, line string, want ...string) {
	t.Helper()
	out, all, _ := statusWith(t, w.c, config.Contract{}, w.tools)
	var findings []string
	for _, f := range all {
		if strings.Contains(f, "closing") {
			findings = append(findings, f)
		}
	}
	if !strings.Contains(out, "\nclosings: "+line+"\n") || !slices.Equal(findings, want) {
		t.Fatalf("%s: %q, want %q, and the line %q in:\n%s", what, findings, want, line, out)
	}
}

// at is a time of the closing's row, as status prints it.
func (w *closer) at(t *testing.T, column string) string {
	t.Helper()
	var at time.Time
	if err := w.pool.QueryRow(context.Background(), `SELECT `+column+` FROM contract_closings`).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return stamp(at)
}

// TestStatusFindsClosings: each finding of a closing on its way, and none
// before its bound.
func TestStatusFindsClosings(t *testing.T) {
	w := newCloser(t)
	sub := w.p.sub.String()
	w.quiet(t)
	const none = "0 open (0 not confirmed, 0 waiting for approval, 0 approved), 0 forgotten and not unsubscribed, 0 cancelled"
	w.finds(t, "with none", none)
	w.tools.alertsOff = "no operator address (WS_SECURITY_ALERT_EMAIL)"
	w.finds(t, "with none, the alerts off", none)
	w.tools.alertsOff = ""

	w.observe(t)
	at := w.now(t)
	w.put(t, w.p, "closed", &at)
	unrecorded := "the stored document of " + sub + " says closed and no closing is recorded"
	w.finds(t, "observing", none+", 1 not recorded", unrecorded)
	w.enforce(t)
	w.finds(t, "at enforce, before the next pass", none+", 1 not recorded")
	execSQL(t, w.pool, `UPDATE contract_accounts SET applied_at = applied_at - interval '11 minutes'`)
	w.finds(t, "at enforce, not recorded for long", none+", 1 not recorded", unrecorded)

	const seen, waiting = "1 open (1 not confirmed, 0 waiting for approval, 0 approved), 0 forgotten and not unsubscribed, 0 cancelled",
		"1 open (0 not confirmed, 1 waiting for approval, 0 approved), 0 forgotten and not unsubscribed, 0 cancelled"
	w.apply(t, w.p)
	execSQL(t, w.pool, `UPDATE contract_closings SET seen_at = clock_timestamp()`)
	w.finds(t, "just seen", seen)
	w.shift(t, "11 minutes")
	w.finds(t, "seen for long", seen, "closing "+sub+" is not confirmed since "+w.at(t, "seen_at"))

	w.answersAgain(t)
	w.steps(t)
	wait := func() string {
		return "1 closings wait for approval, the first of their 30 days ends " + w.at(t, "seen_at + interval '720 hours'")
	}
	w.finds(t, "waiting", waiting, wait())
	w.tools.alertsOff = "no mail server"
	w.finds(t, "with the alerts off", waiting, wait(), "a closing is open and its alerts are off: no mail server")
	w.tools.alertsOff = ""
	w.observe(t)
	w.finds(t, "back at observe", waiting, wait(), "1 closings are open and the mode is observe: nothing goes on")
	w.enforce(t)
	w.shift(t, "30 days")
	w.finds(t, "past its days", waiting, wait(), "closing "+sub+" is past its 30 days")
	w.shift(t, "-30 days")

	w.asked(t)
	w.says(t, 0, "approve "+sub+" -numbers 2 -by ana -now")
	const approved = "1 open (0 not confirmed, 0 waiting for approval, 1 approved), 0 forgotten and not unsubscribed, 0 cancelled"
	w.finds(t, "approved", approved)
	w.shift(t, "2 hours 1 minute")
	w.tools.files = bucketFiles{keys: []string{w.p.user.String() + "/a"}}
	late := "closing " + sub + " is approved and not finished since " + w.at(t, "approved_at")
	w.finds(t, "approved for long", approved, late+" (numbers_left, files_left, events_left, traces_left, hold_open)")
	w.tools.files = bucketFiles{err: errors.New("the bucket's own words")}
	w.finds(t, "with no look at the bucket", approved, late+" (numbers_left, events_left, traces_left, hold_open, the bucket could not be read)")
	w.tools.files = nil
	w.finds(t, "with no bucket", approved, late+" (numbers_left, events_left, traces_left, hold_open, files_left, no bucket is configured)")
}

// TestStatusFindsEndedClosings: a closing cancelled, or forgotten, that the
// platform has yet to hear of, and numbers held with none.
func TestStatusFindsEndedClosings(t *testing.T) {
	w := newCloser(t)
	sub := w.p.sub.String()
	w.quiet(t)
	w.waits(t, "0 days")
	w.says(t, 0, "cancel "+sub+" -by ana")
	const cancelled = "0 open (0 not confirmed, 0 waiting for approval, 0 approved), 0 forgotten and not unsubscribed, 1 cancelled"
	w.finds(t, "cancelled", cancelled)
	w.shift(t, "25 hours")
	w.finds(t, "cancelled yesterday", cancelled, "closing "+sub+" was cancelled and the platform still says closed")

	execSQL(t, w.pool, `UPDATE contract_closings SET canceled_at = NULL, canceled_by = NULL, approved_at = confirmed_at, approved_by = 'ana', forgotten_at = clock_timestamp()`)
	const forgotten = "0 open (0 not confirmed, 0 waiting for approval, 0 approved), 1 forgotten and not unsubscribed, 0 cancelled"
	w.finds(t, "forgotten", forgotten)
	w.shift(t, "61 minutes")
	w.finds(t, "forgotten for long", forgotten, "closing "+sub+" is forgotten here and not unsubscribed since "+w.at(t, "forgotten_at"))

	execSQL(t, w.pool, `DELETE FROM contract_closings`)
	w.put(t, w.p, "active", nil)
	w.excluded(t, `UPDATE devices SET deleted_at = clock_timestamp(), purge_after = $1 WHERE id = ANY ($2)`, store.ClosingHoldDate, w.own)
	w.finds(t, "held with none", "0 open (0 not confirmed, 0 waiting for approval, 0 approved), 0 forgotten and not unsubscribed, 0 cancelled",
		"2 numbers are held with no closing")
}

// emptied takes p's closing to where only the account is left, for the hold
// of the team's number.
func (w *closer) emptied(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	w.waits(t, "0 days")
	w.asked(t)
	w.says(t, 0, "approve "+w.p.sub.String()+" -numbers 2 -by ana -now")
	for _, d := range w.own {
		w.purge(t, d)
	}
	for _, ws := range []uuid.UUID{w.p.user, w.team} {
		if _, err := store.ExportLedger(ctx, w.pool, ws, &ledger.File{Path: t.TempDir() + "/ledger.jsonl"}); err != nil {
			t.Fatal(err)
		}
		w.exec(t, ws, `UPDATE item_events SET settled_at = clock_timestamp(), outcome = 'accepted' WHERE settled_at IS NULL AND parked_at IS NULL`)
	}
	traces, err := w.c.ClosingTraces(ctx, w.p.sub)
	if err != nil {
		t.Fatal(err)
	}
	for _, one := range traces {
		if _, err := w.c.CleanClosing(ctx, w.p.sub, one.Workspace); err != nil {
			t.Fatal(err)
		}
	}
	files, err := w.c.ClosingFiles(ctx, w.p.user, bucketFiles{})
	if err != nil {
		t.Fatal(err)
	}
	w.answersAgain(t)
	if end, err := w.c.ForgetClosing(ctx, w.p.sub, &files); err != nil || !end.Scrubbed {
		t.Fatalf("the emptying: %+v %v", end, err)
	}
}

// TestEmptiedAccountNeedsANewApproval: once its approval no longer counts,
// an emptied account is said to wait like any other, by status, the mail and
// approve, which names nothing that is gone already.
func TestEmptiedAccountNeedsANewApproval(t *testing.T) {
	w := newCloser(t)
	sub := w.p.sub.String()
	w.quiet(t)
	w.emptied(t)
	w.finds(t, "approved", "1 open (0 not confirmed, 0 waiting for approval, 1 approved), 0 forgotten and not unsubscribed, 0 cancelled")
	w.says(t, 0, "", "state=held", "only the account is left")
	w.no(t, "cancel "+sub+" -by ana", closingRefusals[store.ErrClosingScrubbed])

	execSQL(t, w.pool, `UPDATE contract_closings SET confirmed_at = NULL, purge_due_at = NULL, approved_at = NULL, approved_by = NULL`)
	w.shift(t, "11 minutes")
	w.finds(t, "with no approval", "1 open (1 not confirmed, 0 waiting for approval, 0 approved), 0 forgotten and not unsubscribed, 0 cancelled",
		"closing "+sub+" is not confirmed since "+w.at(t, "seen_at"))
	w.says(t, exitRefused, "-check-rollback", "closing sub="+sub)
	w.answersAgain(t)
	if _, err := w.c.ConfirmClosing(context.Background(), w.p.sub); err != nil {
		t.Fatal(err)
	}
	w.finds(t, "confirmed again", "1 open (0 not confirmed, 1 waiting for approval, 0 approved), 0 forgotten and not unsubscribed, 0 cancelled",
		"1 closings wait for approval, the first of their 30 days ends "+w.at(t, "seen_at + interval '720 hours'"))
	w.shift(t, "10 minutes")
	if c := w.mailed(t, t.TempDir(), mailer.ClosingAlertWaits); !c.Scrubbed || c.State != "waiting" {
		t.Fatalf("the mail: %+v", c)
	}
	out := w.says(t, exitRefused, "approve "+sub, "deletes the account "+w.p.user.String()+" for good, once no hold keeps it", " -numbers 0 -by NAME")
	if strings.Contains(out, "their history and files") {
		t.Fatalf("approve names what is gone:\n%s", out)
	}
	w.says(t, 0, "approve "+sub+" -numbers 0 -by ana", "approved closing "+sub+": the account is deleted once no hold keeps it\n")
}

// TestApproveNamesTheSoonerDates: the numbers the person had deleted that go
// before the closing's date are named with their own, before the approval
// and after it, and in the mail; an overdue one is not purged at once.
func TestApproveNamesTheSoonerDates(t *testing.T) {
	w := newCloser(t)
	for _, d := range w.own {
		if _, err := store.NewDevices(w.pool).Quarantine(context.Background(), w.p.user, w.p.user, d, nil); err != nil {
			t.Fatal(err)
		}
	}
	w.linked(t)
	soon := w.now(t).Add(72 * time.Hour)
	w.excluded(t, `UPDATE devices SET purge_after = $2 WHERE id = $1`, w.own[0], soon)
	w.excluded(t, `UPDATE devices SET purge_after = $2 WHERE id = $1`, w.own[1], w.now(t).Add(-time.Hour))
	w.waits(t, "0 days")
	named := []string{"the person had deleted 1 number of them, which go sooner, on their own dates; a cancel saves each only until then:\n",
		"  number " + w.own[0].String() + " from " + stamp(soon) + " on\n"}
	out := w.says(t, exitRefused, "approve "+w.p.sub.String(), named...)
	if strings.Contains(out, "number "+w.own[1].String()+" from") {
		t.Fatalf("the overdue one is said to go on its own date:\n%s", out)
	}
	w.shift(t, "10 minutes")
	if c := w.mailed(t, t.TempDir(), mailer.ClosingAlertWaits); len(c.Sooner) != 1 || c.Sooner[0].ID != w.own[0].String() || !c.Sooner[0].Purge.Equal(soon.Truncate(time.Microsecond)) {
		t.Fatalf("the mail: %+v", c.Sooner)
	}
	w.asked(t)
	w.says(t, 0, "approve "+w.p.sub.String()+" -numbers 3 -by ana", named...)
	if n := w.numbers(t, "deleted_at IS NOT NULL AND purge_after <= clock_timestamp()"); n != 0 {
		t.Fatalf("%d numbers go at once", n)
	}
}

// TestCheckRollbackNamesThePersonsOwn: the older release purges what the
// person had deleted on its own date, which is said and stops nothing.
func TestCheckRollbackNamesThePersonsOwn(t *testing.T) {
	w := newCloser(t)
	if _, err := store.NewDevices(w.pool).Quarantine(context.Background(), w.p.user, w.p.user, w.own[0], nil); err != nil {
		t.Fatal(err)
	}
	w.excluded(t, `UPDATE devices SET deleted_at = deleted_at - interval '31 days', purge_after = purge_after - interval '31 days' WHERE id = $1`, w.own[0])
	w.waits(t, "0 days")
	w.says(t, 0, "-check-rollback", "closing sub="+w.p.sub.String(),
		"the older release purges 1 number the person had deleted on their own dates, the first at once, with no approval asked; WS_DELETED_NUMBER_PURGE=hold keeps them\n",
		"no closing stops a rollback\n")
}

// TestCheckRollbackNamesTheSessions: the older release logs the numbers of a
// waiting closing out, and no valve stops that: said, and stops nothing.
func TestCheckRollbackNamesTheSessions(t *testing.T) {
	w := newCloser(t)
	w.waits(t, "0 days")
	w.excluded(t, `UPDATE devices SET status = 'offline', wa_leftover = '{"jid": "1@s.whatsapp.net", "registration_id": 7}' WHERE id = $1`, w.own[0])
	w.says(t, 0, "-check-rollback", "closing sub="+w.p.sub.String(),
		"  the older release logs 1 number of it out of WhatsApp within the hour, with no approval asked, and WS_DELETED_NUMBER_PURGE=hold does not stop it; "+
			"a cancel after that gives them back to be linked again: if the closing may still be undone, cancel it first\n",
		"no closing stops a rollback\n")
}

// TestCancelGivesBackUnderACancelledClosing: numbers a restore held back
// under a closing its copy has as cancelled come back with the command the
// list names, or the closing begins again.
func TestCancelGivesBackUnderACancelledClosing(t *testing.T) {
	w := newCloser(t)
	cancel := "cancel " + w.p.sub.String() + " -by NAME gives them back"
	w.waits(t, "0 days")
	w.says(t, 0, "cancel "+w.p.sub.String()+" -by ana")
	w.excluded(t, `UPDATE devices SET deleted_at = clock_timestamp(), purge_after = $1 WHERE id = ANY ($2)`, store.ClosingHoldDate, w.own)
	w.says(t, 0, "", "  its closing is cancelled: contract closings "+cancel+", and contract closings restart "+w.p.sub.String()+" -by NAME takes the closing up again\n")
	w.says(t, 0, "cancel "+w.p.sub.String()+" -by bia", "the closing was cancelled already, by ana: 2 numbers of workspace "+w.p.user.String()+" are back, paused\n")
	if n := w.numbers(t, `deleted_at IS NULL AND paused`); n != 2 {
		t.Fatalf("%d numbers are back", n)
	}
	w.says(t, 0, "cancel "+w.p.sub.String()+" -by bia", "already cancelled by ana at ")
}

// TestCancelWritesTheLedger: when the command returns, the deletion ledger
// says each number came back; one that cannot be written is said, with how
// to write it.
func TestCancelWritesTheLedger(t *testing.T) {
	w := newCloser(t)
	w.waits(t, "0 days")
	path := t.TempDir() + "/ledger.jsonl"
	commandEnv(t, w.pool, path)
	cancel := []string{"closings", "cancel", w.p.sub.String(), "-by", "ana"}
	var out bytes.Buffer
	if err := contractCommand(cancel, &out); err != nil || strings.Contains(out.String(), "warning") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: the test's own file.
	if err != nil {
		t.Fatal(err)
	}
	read, err := ledger.Read(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	var back []uuid.UUID
	for _, l := range read.Lines {
		if l.Type == ledger.TypeRecovered {
			back = append(back, l.DeviceID)
		}
	}
	slices.SortFunc(back, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	if !slices.Equal(back, w.own) {
		t.Fatalf("the ledger brings back %v, want %v", back, w.own)
	}

	w.says(t, 0, "restart "+w.p.sub.String()+" -by ana")
	w.apply(t, w.p)
	w.answersAgain(t)
	w.steps(t)
	w.tools.ledger = func(context.Context, uuid.UUID) error { return errors.New("a full disk") }
	w.says(t, 0, strings.Join(cancel[1:], " "), "2 numbers are back", "warning: the deletion ledger could not be written", "whatserverd deletions export-ledger (a full disk)")
}

// TestReopenedClosingIsNotSaidClosed: below enforce the document that ends a
// closing is stored and not applied, and the list, status and the mail say
// so.
func TestReopenedClosingIsNotSaidClosed(t *testing.T) {
	w := newCloser(t)
	sub := w.p.sub.String()
	w.quiet(t)
	w.waits(t, "0 days")
	w.observe(t)
	w.put(t, w.p, "active", nil)
	const says = "  the platform's document no longer says closed: the closing ends at enforce, or with closings cancel\n"
	w.says(t, 0, "", "state=seen", says)
	w.says(t, 0, "show "+sub, says)
	w.finds(t, "at observe", "1 open (1 not confirmed, 0 waiting for approval, 0 approved), 0 forgotten and not unsubscribed, 0 cancelled",
		"1 closings are open and the mode is observe: nothing goes on",
		"closing "+sub+" is open and the platform's document no longer says closed: it ends at enforce, or with closings cancel")
	if c := w.mailed(t, t.TempDir(), mailer.ClosingAlertStopped); !c.Reopened || c.StoredClosed {
		t.Fatalf("the mail: %+v", c)
	}
}
