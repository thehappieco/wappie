package wsapi

import (
	"encoding/json"
	"strings"
	"testing"

	"whatserver2/internal/store"
)

// The largest message offered for a second look comes back in a frame the
// socket takes, counted as it travels: in base64, with its envelope and the
// longest names around it. The sealed value is longer than the opened one, so
// what comes back is never larger than what was offered.
func TestTheLargestReprojectionFitsInAFrame(t *testing.T) {
	id := strings.Repeat("f", 36)
	travels := func(raw int) int {
		t.Helper()
		f, err := encode(TypeReprojectPut, strings.Repeat("r", 64), ReprojectRequest{DeviceID: id, UID: id, Raw: make([]byte, raw)})
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		return len(b)
	}
	if n := travels(store.MaxReprojectBytes); n > readLimit {
		t.Errorf("%d bytes travel as %d, over the socket's %d", store.MaxReprojectBytes, n, readLimit)
	}
	// The case that closed the connection, so the bound is not idle.
	if n := travels(800_000); n <= readLimit {
		t.Errorf("800000 bytes travel as %d: the socket takes them, raise MaxReprojectBytes", n)
	}
}
