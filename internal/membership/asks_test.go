package membership

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/thehappieco/kit/contract/contracttest"

	"whatserver2/internal/store"
)

// TestLeaderAsks: a mode notice "ask" has the leader GET every held sub,
// and "ask:<sub>" that one, which moves the time of the answer; any other
// text asks about nobody, and a GET that fails is not tried again.
func TestLeaderAsks(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	var subs []uuid.UUID
	for range 3 {
		_, sub := w.held(t)
		subs = append(subs, sub)
	}
	run(t, w.leader(w.members, w.logs, lockKey(t)))
	eventually(t, 10*time.Second, "the round", func() bool { return w.state(t).RoundGeneration != nil })

	// answered lists the subs that answered, agreeing, at or after since.
	answered := func(since time.Time) []uuid.UUID {
		t.Helper()
		answers, _, err := w.contract.Answers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []uuid.UUID
		for _, a := range answers {
			if a.At != nil && !a.At.Before(since) && a.Agrees {
				out = append(out, a.Sub)
			}
		}
		return out
	}
	ask := func(payload string) (since time.Time, gets int) {
		t.Helper()
		_, since, err := w.contract.Answers(ctx, uuid.Nil)
		if err != nil {
			t.Fatal(err)
		}
		gets = w.fake.Count(contracttest.CallAccount)
		if err := w.contract.Wake(ctx, payload); err != nil {
			t.Fatal(err)
		}
		return since, gets
	}
	// ends waits for the nth ask's end.
	ends := func(n int) {
		t.Helper()
		eventually(t, 10*time.Second, "the ask's end", func() bool {
			return len(w.logs.Lines("asked the platform for the stored documents again")) == n
		})
	}
	since, gets := ask(AskAll)
	eventually(t, 10*time.Second, "every answer", func() bool { return len(answered(since)) == 3 })
	ends(1)
	if n := w.fake.Count(contracttest.CallAccount) - gets; n != 3 {
		t.Fatalf("%d GETs for 3 subs", n)
	}
	// One sub, after two notices that name nobody held.
	if _, err := w.pool.Exec(ctx, `SELECT pg_notify($1, 'ask:nobody'), pg_notify($1, $2)`, store.ContractModeChannel, AskFor(uuid.New())); err != nil {
		t.Fatal(err)
	}
	since, gets = ask(AskFor(subs[1]))
	eventually(t, 10*time.Second, "one answer", func() bool { return len(answered(since)) > 0 })
	ends(2)
	if got := answered(since); !slices.Equal(got, subs[1:2]) || w.fake.Count(contracttest.CallAccount)-gets != 1 {
		t.Fatalf("one sub asked: %v answered, %d GETs", got, w.fake.Count(contracttest.CallAccount)-gets)
	}
	// The platform refuses: one GET each, which the client sends twice, and
	// nobody's time moves.
	w.fake.RefuseAlways(contracttest.CallAccount, "unavailable")
	since, gets = ask(AskAll)
	ends(3)
	if n := w.fake.Count(contracttest.CallAccount) - gets; n != 6 || len(answered(since)) != 0 {
		t.Fatalf("refused: %d GETs, %v answered", n, answered(since))
	}
}
