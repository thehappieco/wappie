package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/store"
)

// contract recovery-notice: each line of on, off and status, with the count
// of documents due, those not yet sent again without the notice and why, and
// the line that says all were; a wrong line exits 2 and changes nothing.
func TestRecoveryNoticeCommand(t *testing.T) {
	ctx := context.Background()
	w := newOpWorld(t)
	p, closed := w.person(t), w.person(t)
	w.put(t, p, "active", nil)
	w.put(t, closed, "active", nil)
	execSQL(t, w.pool, `INSERT INTO contract_person_notices (user_id, kind, at, counts)
		SELECT id, 'credentials_revoked', clock_timestamp(), '{"sessions": 1}' FROM unnest($1::uuid[]) id`, []uuid.UUID{p.user, closed.user})
	document := func(sub uuid.UUID) store.ContractPerson {
		t.Helper()
		d, ok, err := w.c.PersonOf(ctx, sub)
		if err != nil || !ok {
			t.Fatalf("the document of %s: %v %v", sub, ok, err)
		}
		return d
	}
	sent := func(sub uuid.UUID, outcome store.ContractSnapshotOutcome, class string) {
		t.Helper()
		d := document(sub)
		if _, err := w.c.PersonSent(ctx, sub, d.Seq, d.MeasuredAt, outcome, class,
			store.ContractSnapshotTimes{Every: time.Hour, BackoffMin: time.Minute, BackoffMax: time.Minute}); err != nil {
			t.Fatal(err)
		}
	}
	sent(p.sub, store.SnapshotAccepted, "")
	sent(closed.sub, store.SnapshotAccepted, "")

	const notDone = "not yet: the platform must not go back below its release that reads the notice"
	const done = "done: the platform holds no document with the notice"
	const settingsOff = "settings are off: no document is sent until whatserverd contract settings read or on"
	for _, line := range []string{"recovery-notice", "recovery-notice sideways", "recovery-notice on extra", "recovery-notice off -by ana",
		"recovery-notice on -all", "recovery-notice status -all", "recovery-notice closed", "recovery-notice closed -sub x"} {
		w.does(t, exitUsage, strings.Fields(line))
	}
	// The answer is always the last line, the settings' before it.
	last := func(out, want string) {
		t.Helper()
		if !strings.HasSuffix(out, "\n"+want+"\n") {
			t.Fatalf("the last line is not %q:\n%s", want, out)
		}
	}
	last(w.does(t, 0, words("recovery-notice status"), "recovery notice: off (never turned)", "people with a notice not seen: 2",
		"documents the platform may hold with the notice: 0", settingsOff), done)

	w.does(t, 0, words("recovery-notice on"), "contract recovery-notice: off -> on", "documents due now, to be sent again with the notice: 2",
		"recovery notice: on (since ")
	w.does(t, 0, words("recovery-notice on"), "contract recovery-notice: already on")
	sent(p.sub, store.SnapshotAccepted, "")
	sent(closed.sub, store.SnapshotAccepted, "")
	if out := w.does(t, 0, words("recovery-notice status"), "documents the platform may hold with the notice: 2"); strings.Contains(out, done) ||
		strings.Contains(out, notDone) {
		t.Fatalf("on, it says whether a rollback may go on:\n%s", out)
	}

	execSQL(t, w.pool, `UPDATE contract_accounts SET status = 'closed' WHERE sub = $1`, closed.sub)
	if out := w.does(t, 0, words("recovery-notice off"), "contract recovery-notice: on -> off", "documents due now, to be sent again without the notice: 1",
		"documents the platform may hold with the notice: 2", "sub "+p.sub.String()+": due ",
		"sub "+closed.sub.String()+": the account is closed or not followed; Wappie sends it no document; ask the platform, then recovery-notice closed -sub S", settingsOff,
		notDone); strings.Contains(out, done) {
		t.Fatalf("done too early:\n%s", out)
	} else {
		last(out, notDone)
	}
	sent(p.sub, store.SnapshotFailed, "transport")
	w.does(t, 0, words("recovery-notice status"), "1 tries, the last transport", notDone)
	execSQL(t, w.pool, `UPDATE contract_persons SET parked_at = clock_timestamp() WHERE sub = $1`, p.sub)
	w.does(t, 0, words("recovery-notice status"), "parked since ", "(transport); turn it off again for one more try")
	w.does(t, 0, words("recovery-notice off"), "contract recovery-notice: already off", "documents due now, to be sent again without the notice: 1")
	sent(p.sub, store.SnapshotAccepted, "")
	last(w.does(t, 0, words("recovery-notice status"), "documents the platform may hold with the notice: 1"), notDone)
	w.refuses(t, words("recovery-notice closed -sub %s", p.sub), "not a closed account whose last document carried the notice")
	out := w.does(t, 0, words("recovery-notice closed -sub %s", closed.sub), "sub "+closed.sub.String()+" is no longer listed",
		"documents the platform may hold with the notice: 0")
	last(out, done)
	if strings.Contains(out, notDone) {
		t.Fatalf("done and not yet:\n%s", out)
	}

	// After a restore, no mark is believed.
	last(w.does(t, 0, words("recovery-notice off -all"), "contract recovery-notice: already off",
		"documents due now, to be sent again without the notice: 1", "sub "+p.sub.String()+": due "), notDone)
	sent(p.sub, store.SnapshotAccepted, "")
	last(w.does(t, 0, words("recovery-notice status")), done)
}
