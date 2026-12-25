package store_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/store"
)

// TestAMovedNumbersObjectsAreNoOrphans: a moved number's objects stay under
// the prefix of the workspace it left. The orphan pass finds neither them
// nor an object there that no row names, in either workspace, and no delete
// reaches the bucket through the workspace it left. The number's own delete
// does, for its objects only.
func TestAMovedNumbersObjectsAreNoOrphans(t *testing.T) {
	a := newArchive(t)
	ctx := context.Background()
	devices, storage := store.NewDevices(a.pool), store.NewStorage(a.pool)
	owner, personal := transferOwner(t, a, "owner")
	key := func(h string) string { return a.tenant.String() + "/" + h + "/" + strings.Repeat(h, 32) }
	moved, unnamed := key("ab"), key("cd")
	bucket := map[string]bool{moved: true, unnamed: true}
	remove := func(_ context.Context, k string) error { delete(bucket, k); return nil }
	a.insert(t, row{ts: time.Now(), chat: "friend", object: moved})
	if err := devices.SetPaused(ctx, a.tenant.String(), a.device.String(), true); err != nil {
		t.Fatal(err)
	}
	if _, err := devices.TransferPersonal(ctx, a.tenant, owner, a.device, personal); err != nil {
		t.Fatal(err)
	}
	orphans := func(tenant uuid.UUID) []string {
		t.Helper()
		keys, err := storage.UnreferencedObjects(ctx, tenant, 1000)
		if err != nil {
			t.Fatal(err)
		}
		return keys
	}
	for _, tenant := range []uuid.UUID{a.tenant, personal} {
		if keys := orphans(tenant); len(keys) != 0 {
			t.Fatalf("the orphan pass would delete %v", keys)
		}
		for _, k := range []string{moved, unnamed} {
			if err := storage.DeleteObject(ctx, tenant, k, remove); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(bucket) != 2 {
		t.Fatalf("a delete reached the bucket; left: %v", bucket)
	}

	if err := devices.Delete(ctx, personal.String(), a.device.String()); err != nil {
		t.Fatal(err)
	}
	if keys := orphans(personal); !slices.Equal(keys, []string{moved}) {
		t.Fatalf("after the number's delete the orphan pass finds %v, want the moved key", keys)
	}
	if err := storage.DeleteObject(ctx, personal, moved, remove); err != nil {
		t.Fatal(err)
	}
	if bucket[moved] || !bucket[unnamed] {
		t.Fatalf("left in the bucket: %v, want only the unnamed object", bucket)
	}
}
