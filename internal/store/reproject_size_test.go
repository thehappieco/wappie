package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/domain"
	"whatserver2/internal/store"
)

// A message too large to come back in one frame is not offered, and those
// around it are. Fictional number.
func TestUnsupportedLeavesOutWhatCannotComeBack(t *testing.T) {
	ctx := context.Background()
	m, tenant, device, _ := chatFixtureWithPool(t)
	for waID, size := range map[string]int{
		"SMALL": 100, "UNDER": store.MaxReprojectBytes - 1, "LARGEST": store.MaxReprojectBytes, "TOO-LARGE": store.MaxReprojectBytes + 1, "SMALL-TOO": 100,
	} {
		if _, err := m.Insert(ctx, store.InsertMessage{
			UID: uuid.New(), TenantID: tenant, DeviceID: device, WAID: waID,
			ChatKey: "155501000778@s.whatsapp.net", TS: time.Now(), Kind: domain.KindMessage, Type: domain.TypeUnsupported,
			Source: domain.SourceLive, ContentKeyID: 1, RawSealed: make([]byte, size),
		}); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := m.Unsupported(ctx, tenant, device, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range rows {
		got[r.WAID] = true
	}
	if len(got) != 4 || got["TOO-LARGE"] {
		t.Fatalf("offered %v, want all but TOO-LARGE", got)
	}
}
