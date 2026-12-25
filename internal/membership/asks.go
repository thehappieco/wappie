package membership

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// The forced ask (DS62): whatserverd contract ask, and a hold's release,
// need the platform's answer of now for everyone, or for one person, and no
// command calls the platform. They send a mode notice, "ask" or
// "ask:<sub>", and the leader GETs each held sub, one at a time at the
// round's pace. Each signed answer is stored as any other, and the command
// waits for its time in contract_accounts.

// AskAll is the mode notice that asks about every held sub; followed by a
// colon and a sub, about that one.
const AskAll = "ask"

// AskFor is the notice that asks about sub alone.
func AskFor(sub uuid.UUID) string { return AskAll + ":" + sub.String() }

// asked is what the notices asked for and the loop has not begun.
type asked struct {
	mu   sync.Mutex
	all  bool
	subs map[uuid.UUID]bool
	wake chan struct{}
}

func newAsked() *asked {
	return &asked{subs: map[uuid.UUID]bool{}, wake: make(chan struct{}, 1)}
}

// isAsk reports whether a mode notice is an ask's.
func isAsk(payload string) bool { return payload == AskAll || strings.HasPrefix(payload, AskAll+":") }

// notice takes an ask's notice.
func (a *asked) notice(payload string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if payload == AskAll {
		a.all = true
	} else if sub, err := uuid.Parse(strings.TrimPrefix(payload, AskAll+":")); err == nil {
		a.subs[sub] = true
	}
	kick(a.wake)
}

// take empties it.
func (a *asked) take() (all bool, subs map[uuid.UUID]bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	all, subs = a.all, a.subs
	a.all, a.subs = false, map[uuid.UUID]bool{}
	return all, subs
}

// asks GETs what the notices ask for until ctx ends. A failed GET is
// logged and not tried again: the command that waits says who did not
// answer, and asks again.
func (l *Leader) asks(ctx context.Context, a *asked) {
	m := l.Members
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.wake:
		}
		all, only := a.take()
		held, _, err := m.Contract.Answers(ctx)
		if err != nil {
			if ctx.Err() == nil {
				l.log().Warn("contract: could not read whom to ask the platform about", "error", err)
			}
			continue
		}
		began, n, failed := time.Now(), 0, 0
		for _, h := range held {
			if !all && !only[h.Sub] {
				continue
			}
			if m.paced(ctx) != nil {
				return
			}
			n++
			if _, err := m.get(ctx, h.Sub); err != nil {
				failed++
			}
		}
		if n > 0 {
			l.log().Info("contract: asked the platform for the stored documents again", "subs", n, "failed", failed, "took", time.Since(began).Round(time.Millisecond))
			if m.enforcing(ctx) {
				// An answer may have brought a newer document.
				m.wakeApply()
			}
		}
	}
}
