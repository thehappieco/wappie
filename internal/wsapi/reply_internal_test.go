package wsapi

import (
	"encoding/json"
	"log/slog"
	"math"
	"testing"
)

// An answer JSON cannot carry is an error for its request: the client waits
// for one or the other.
func TestAnAnswerThatCannotBeWrittenIsAnError(t *testing.T) {
	s := &session{out: make(chan Frame, 2), log: slog.New(slog.DiscardHandler)}
	s.reply(TypePage, "r1", map[string]float64{"lat": math.NaN()})
	select {
	case f := <-s.out:
		var e Error
		if err := json.Unmarshal(f.Payload, &e); err != nil || f.Type != TypeError || f.ReqID != "r1" || e.Code != ErrCodeInternal {
			t.Errorf("answered %+v, %v", f, err)
		}
	default:
		t.Fatal("nothing was answered")
	}
}
