package wsapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"whatserver2/internal/membership/membershiptest"
)

// TestHotPathTimingsMatchTheDocs: docs/contract.md's bounds on the
// socket's background checks (its "hot path" rows and its freshness
// prose) are this package's.
func TestHotPathTimingsMatchTheDocs(t *testing.T) {
	rows := membershiptest.Timings(t, "../../docs/contract.md")
	for name, want := range map[string]string{
		"hot path":       membershiptest.Spoken(atActEvery),
		"hot path bound": membershiptest.Spoken(atActBound),
	} {
		if got := rows[name]; got != want {
			t.Errorf("docs/contract.md's timing %q is %q, the code's is %q", name, got, want)
		}
	}
	b, err := os.ReadFile("../../docs/contract.md")
	if err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprintf("at most %d at once for the socket's sends and group acts", atActsInFlight); !strings.Contains(strings.Join(strings.Fields(string(b)), " "), s) {
		t.Errorf("docs/contract.md does not say %q", s)
	}
}

// TestTheGrantPagesFramesAreAsDocumented: docs/contract.md's samples of the
// grant page's frames have exactly the fields the socket reads and writes,
// in their order, so that the page (in Wappie Cloud) is written from them
// and a changed frame changes the text.
func TestTheGrantPagesFramesAreAsDocumented(t *testing.T) {
	b, err := os.ReadFile("../../docs/contract.md")
	if err != nil {
		t.Fatal(err)
	}
	_, text, ok := strings.Cut(string(b), "\n### The page's frames, field by field\n")
	if !ok {
		t.Fatal("docs/contract.md has no such section")
	}
	text, _, _ = strings.Cut(text, "\n## ")
	var samples []string
	for i, part := range strings.Split(text, "```") {
		if i%2 == 1 {
			samples = append(samples, strings.TrimPrefix(part, "json\n"))
		}
	}
	at := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	const id, name = "…", "Nightly report"
	want := []any{
		TokenGrantContextRequest{TokenID: id, DeviceIDs: []string{id}},
		TokenGrantContext{TokenID: id, Name: name, ReadingKey: id, ReadingKeyFingerprint: id, IdentityID: id, Live: true, Fresh: true, FetchedAt: &at,
			Numbers: []TokenGrantNumber{{DeviceID: id, ArchiveTenantID: id, Epoch: 1, ArchiveKeyFingerprint: id, Read: "applied"}}},
		TokenGrantRequest{TokenID: id, DeviceID: id, Epoch: 1, ArchiveKeyFingerprint: id, SealedDSK: []byte("sealed")},
		Readers{DeviceID: id, Readers: []KeyHolder{{UserID: id, Email: id, Role: "owner", Epoch: 1, GrantedAt: at, GrantedBy: id}},
			Tokens: []TokenKeyHolder{{ID: id, Name: name, Epoch: 1, GrantedAt: at, GrantedBy: id}}},
		TokenWaitingRequest{DeviceIDs: []string{id}},
		TokenWaitingList{Tokens: []TokenWaiting{{DeviceID: id, TokenID: id, Name: name}}},
	}
	if len(samples) != len(want) {
		t.Fatalf("%d samples, want %d", len(samples), len(want))
	}
	for i, v := range want {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		// The sealed key's sample is not base64: any text will do there.
		code := strings.Replace(string(raw), base64.StdEncoding.EncodeToString([]byte("sealed")), id, 1)
		var doc bytes.Buffer
		if err := json.Compact(&doc, []byte(samples[i])); err != nil {
			t.Fatalf("sample %d: %v\n%s", i+1, err, samples[i])
		}
		if doc.String() != code {
			t.Errorf("sample %d:\nthe docs %s\nthe code %s", i+1, doc.String(), code)
		}
	}
}
