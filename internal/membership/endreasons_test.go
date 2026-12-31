package membership

import (
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/mcpview"
	"whatserver2/internal/store"
)

// TestTheEndReasonsSentArePinned: the list is written out here, so sending
// another word takes a change of both. Every one is the kit's, and the one
// the kit has and Wappie holds back is credentials_revoked alone: a new word
// of a later kit fails here until someone says whether Wappie sends it.
func TestTheEndReasonsSentArePinned(t *testing.T) {
	want := []string{"access_lost", "ai_key_deleted", "console", "expired", "idle", "member_disabled", "member_removed",
		"pending_expired", "reader", "relay_failed", "replaced", "reuse_detected", "service_disabled", "service_removed"}
	if got := slices.Sorted(slices.Values(sentEndReasons)); !slices.Equal(got, want) {
		t.Fatalf("sent: %v, want %v", got, want)
	}
	held := slices.DeleteFunc(kc.EndReasons(), func(r string) bool { return slices.Contains(want, r) })
	if !slices.Equal(held, []string{store.ReasonCredentialsRevoked}) {
		t.Fatalf("the kit's reasons Wappie does not send: %v", held)
	}
	if len(kc.EndReasons()) != len(want)+len(held) {
		t.Fatalf("a reason sent is not the kit's: %v", kc.EndReasons())
	}
}

// TestARecoveryIsNotSentAsAnEndReason: a connection and an integration that a
// recovery ended go with their status and time and a null end_reason, as
// before kit v0.16.0; every sent reason goes as it is stored.
func TestARecoveryIsNotSentAsAnEndReason(t *testing.T) {
	at := time.Now().UTC().Truncate(time.Second)
	reasons := func(stored string) (connection, integration *string) {
		t.Helper()
		c, ok := connectionRow(store.ContractMCPConnection{ID: uuid.New(), Restricted: true, Kind: store.KindMetadata, Status: mcpview.StatusRevoked, RevokedAt: &at,
			RevokeReason: stored, ExpiresAt: at.Add(time.Hour)}, at)
		if !ok || c.EndedAt == nil {
			t.Fatalf("%s: the connection's row: %+v %v", stored, c, ok)
		}
		i, ok := integrationRow(store.ContractIntegration{ID: uuid.New(), Config: aiConfigOn(t, at.Add(time.Hour), uuid.New(), uuid.New()), Status: mcpview.StatusRevoked, RevokedAt: &at,
			RevokeReason: stored, ExpiresAt: at.Add(time.Hour)}, at)
		if !ok || i.EndedAt == nil {
			t.Fatalf("%s: the integration's row: %+v %v", stored, i, ok)
		}
		return c.EndReason, i.EndReason
	}
	if c, i := reasons(store.ReasonCredentialsRevoked); c != nil || i != nil {
		t.Fatalf("a recovery is sent: %v %v", c, i)
	}
	for _, r := range sentEndReasons {
		if c, i := reasons(r); c == nil || *c != r || i == nil || *i != r {
			t.Errorf("%s: %v %v", r, c, i)
		}
	}
}
