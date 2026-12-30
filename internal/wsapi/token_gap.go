package wsapi

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"

	"whatserver2/internal/store"
)

// A token's subscription outlives what narrows the token without a new
// version: a key rotation, the text switch, the api switch, a closed
// workspace. The writer withholds the number's frames meanwhile, and once
// the token reads it again they flow on the same subscription. So the client
// is told of the gap, with a lag frame that names the first sequence
// withheld, before the first frame that passes and within about a second
// when none does. A seq says nothing by itself: the workspace's numbers
// share one. A person's socket needs none of this: whatever takes their Read
// closes it.

// gap is what was withheld of one number, or of one replay: the first
// sequence, how many rows, and the subscribe they answer.
type gap struct {
	first int64
	rows  int
	reqID string
}

func (g *gap) add(f Frame) {
	if g.rows == 0 || f.seq < g.first {
		g.first = f.seq
	}
	g.rows++
	g.reqID = f.ReqID
}

// withhold notes a frame the writer drops because the token does not read
// its number now. One with no place in the archive (a presence, a chat's
// change) leaves no gap: nothing could fetch it again.
func (s *session) withhold(f Frame, replay *gap) {
	if f.seq == 0 {
		return
	}
	replay.add(f)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gaps == nil {
		s.gaps = map[uuid.UUID]gap{}
	}
	g := s.gaps[f.device]
	g.add(f)
	s.gaps[f.device] = g
}

// gapFrame is a token's frame as the gaps leave it. A replay that withheld
// rows ends before the first of them, so its client never keeps a cursor
// past a row it did not get. replay is the writer's own, emptied where a
// replay begins and ends; an ended subscription takes its gaps with it.
func (s *session) gapFrame(f Frame, replay *gap) (Frame, bool) {
	switch f.Type {
	case TypeReplayBegin:
		*replay = gap{}
	case TypeReplayEnd:
		withheld := *replay
		*replay = gap{}
		if withheld.rows == 0 {
			return f, true
		}
		var end ReplayEnd
		if err := json.Unmarshal(f.Payload, &end); err != nil {
			return f, false
		}
		end.LastSeq, end.Count = min(end.LastSeq, withheld.first-1), end.Count-withheld.rows
		b, err := json.Marshal(end)
		if err != nil {
			return f, false
		}
		f.Payload = b
	case TypeSubscriptionEnded:
		*replay = gap{}
		s.mu.Lock()
		s.gaps = nil
		s.mu.Unlock()
	}
	return f, true
}

// gapsOver takes out and returns, as one, the gaps of the numbers the token
// reads under live. One of a number its subscription carries no more (it
// was deleted, and is back) is let go: none of its frames come here again.
func (s *session) gapsOver(live store.TokenLive) gap {
	s.mu.Lock()
	var back []uuid.UUID
	for d := range s.gaps {
		if _, ok := live.Reads[d]; ok {
			back = append(back, d)
		}
	}
	s.mu.Unlock()
	var over gap
	for _, d := range back {
		carried := s.carries(d)
		s.mu.Lock()
		g := s.gaps[d]
		delete(s.gaps, d)
		s.mu.Unlock()
		if !carried || g.rows == 0 {
			continue
		}
		if over.rows == 0 || g.first < over.first {
			over.first = g.first
		}
		over.rows, over.reqID = over.rows+g.rows, g.reqID
	}
	return over
}

// tellGap writes one lag frame for the numbers a token reads again under
// live, if any was withheld. Only the writer calls it. It reports false once
// the connection cannot be written to.
func (s *session) tellGap(ctx context.Context, live store.TokenLive) bool {
	over := s.gapsOver(live)
	if over.rows == 0 {
		return true
	}
	f, err := encode(TypeLag, over.reqID, Lag{FromSeq: over.first, Dropped: over.rows})
	if err != nil {
		s.log.Error("encoding a frame failed", "type", TypeLag, "error", err)
		return false
	}
	if err := s.write(ctx, f); err != nil {
		return false
	}
	if m := s.srv.cfg.Metrics; m != nil {
		m.WSLagEvents.Inc()
		m.WSFramesSent.WithLabelValues(TypeLag).Inc()
	}
	return true
}

// wakeForGaps wakes the writer when a number it withheld is readable again
// under the newest check: with no traffic, nothing else would.
func (s *session) wakeForGaps() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for d := range s.gaps {
		if _, ok := s.tokenLive.Reads[d]; ok {
			select {
			case s.readsBack <- struct{}{}:
			default:
			}
			return
		}
	}
}
