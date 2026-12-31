package datacheck_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"

	"whatserver2/internal/datacheck"
	"whatserver2/internal/media"
	"whatserver2/internal/store"
)

// moveToPersonal moves the seeded number to its owner's Personal, as the
// console does, and returns that workspace. The number's two object keys
// stay under w.tenant's prefix, as the object no row names does.
func (w *world) moveToPersonal(t *testing.T) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	w.exec(t, w.tenant, `DELETE FROM device_key_grants WHERE user_id = $1`, w.person)
	w.exec(t, w.tenant, `DELETE FROM device_permissions WHERE user_id = $1`, w.person)
	var personal uuid.UUID
	if err := w.pool.QueryRow(ctx, `SELECT id FROM tenants WHERE personal_owner_id = $1`, w.owner).Scan(&personal); err != nil {
		t.Fatal(err)
	}
	devices := store.NewDevices(w.pool)
	if err := devices.SetPaused(ctx, w.tenant.String(), w.device.String(), true); err != nil {
		t.Fatal(err)
	}
	if _, err := devices.TransferPersonal(ctx, w.tenant, w.owner, w.device, personal); err != nil {
		t.Fatal(err)
	}
	return personal
}

// findings is s without its counts and digest.
func findings(s *datacheck.ObjectSet) datacheck.ObjectSet {
	if s == nil {
		return datacheck.ObjectSet{}
	}
	f := *s
	f.Count, f.Bytes, f.Listing = 0, 0, ""
	return f
}

// TestARecordedMoveIsNoProblem: a moved number's objects stay under the
// prefix of the workspace it left, and are accepted there and in the
// workspace that names them. The object no row names stays a problem, and
// so does the moved key whose object is gone.
func TestARecordedMoveIsNoProblem(t *testing.T) {
	w := seed(t)
	_, before, _ := w.run(t, "", true)
	for _, field := range []string{"named_elsewhere", "outside_recorded"} {
		if bytes.Contains(before, []byte(field)) {
			t.Fatalf("a database with no move shows %s", field)
		}
	}
	personal := w.moveToPersonal(t)

	m, _, sums := w.run(t, "", true)
	team, dest := m.Objects.Workspaces[w.tenant.String()], m.Objects.Workspaces[personal.String()]
	// The seed's unnamed object also fails its hash.
	if got, want := findings(team), (datacheck.ObjectSet{HashMismatch: 1, NotInDatabase: 2, NamedElsewhere: 1}); got != want {
		t.Fatalf("the workspace it left: %+v, want %+v", got, want)
	}
	if got, want := findings(dest), (datacheck.ObjectSet{Missing: 1, OutsidePrefix: 2, OutsideRecorded: 2}); got != want {
		t.Fatalf("the workspace it moved to: %+v, want %+v", got, want)
	}
	if team.Count != 2 || dest.Count != 0 || strings.Count(sums, "\n") != 3 {
		t.Fatalf("listed: %d and %d, %q", team.Count, dest.Count, sums)
	}
	if team.Problems() != 2 || dest.Problems() != 1 {
		t.Fatalf("%d and %d problems, want 2 and 1", team.Problems(), dest.Problems())
	}
	var summary bytes.Buffer
	if err := datacheck.WriteSummary(&summary, m); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summary.String(), "1 objects here named by the workspace a number moved to") ||
		!strings.Contains(summary.String(), "2 keys under the prefix of one it came from") {
		t.Fatalf("the summary does not say what it accepted:\n%s", summary.String())
	}

	// The object itself is still checked: another size, then other bytes.
	w.bucket.put(w.mediaKey, []byte("short"))
	m, _, _ = w.run(t, "", true)
	if s := m.Objects.Workspaces[w.tenant.String()]; s.SizeMismatch != 1 || s.HashMismatch != 2 {
		t.Fatalf("an altered object of a move: %+v", s)
	}
	// The claim that keeps it from the other workspace's deletes, too.
	w.exec(t, personal, `DELETE FROM storage_objects WHERE object_key = $1`, w.mediaKey)
	m, _, _ = w.run(t, "", true)
	if s := m.Objects.Workspaces[personal.String()]; s.NoStorageRow != 1 || s.Problems() != 2 {
		t.Fatalf("a moved key with no storage row: %+v", s)
	}
}

// TestAMoveNobodyRecordedStaysAProblem: without the record the same keys are
// problems on both sides, and a record between two workspaces says nothing
// of a third's keys.
func TestAMoveNobodyRecordedStaysAProblem(t *testing.T) {
	w := seed(t)
	personal := w.moveToPersonal(t)
	foreign := w.tenant.String() + "/cd/" + strings.Repeat("cd", 32)
	w.exec(t, w.other, `INSERT INTO storage_objects (tenant_id, object_key, bytes) VALUES ($1, $2, 1)`, w.other, foreign)
	m, _, _ := w.run(t, "", true)
	if s := m.Objects.Workspaces[w.other.String()]; findings(s) != (datacheck.ObjectSet{OutsidePrefix: 1}) || s.Problems() != 1 {
		t.Fatalf("a third workspace's key: %+v", s)
	}

	w.exec(t, w.tenant, `DELETE FROM device_transfers`)
	m, _, _ = w.run(t, "", true)
	team, dest := m.Objects.Workspaces[w.tenant.String()], m.Objects.Workspaces[personal.String()]
	if got, want := findings(team), (datacheck.ObjectSet{HashMismatch: 1, NotInDatabase: 2}); got != want || team.Problems() != 3 {
		t.Fatalf("the workspace it left: %+v, want %+v", got, want)
	}
	if got, want := findings(dest), (datacheck.ObjectSet{OutsidePrefix: 2}); got != want || dest.Problems() != 2 {
		t.Fatalf("the workspace it moved to: %+v, want %+v", got, want)
	}
}

// TestAMovedKeyBothWorkspacesName: an object a number left behind and one
// that moved both name is in the database on its own prefix, and accepted
// on the other. Missing, it is missing from both.
func TestAMovedKeyBothWorkspacesName(t *testing.T) {
	w := seed(t)
	personal := w.moveToPersonal(t)
	for _, key := range []string{w.mediaKey, w.missingKey} {
		w.exec(t, w.tenant, `INSERT INTO storage_objects (tenant_id, object_key, bytes) VALUES ($1, $2, $3)`,
			w.tenant, key, len("ciphertext of an attachment"))
	}
	m, _, _ := w.run(t, "", true)
	if got, want := findings(m.Objects.Workspaces[w.tenant.String()]),
		(datacheck.ObjectSet{HashMismatch: 1, NotInDatabase: 1, Missing: 1, NoMediaRow: 2}); got != want {
		t.Fatalf("the workspace it left: %+v, want %+v", got, want)
	}
	if got, want := findings(m.Objects.Workspaces[personal.String()]),
		(datacheck.ObjectSet{Missing: 1, OutsidePrefix: 2, OutsideRecorded: 2}); got != want {
		t.Fatalf("the workspace it moved to: %+v, want %+v", got, want)
	}
}

// TestAMoveInOneWorkspaceScope: a check of either side alone accepts the
// move too, and the destination's reads the moved objects, which its
// listing does not reach.
func TestAMoveInOneWorkspaceScope(t *testing.T) {
	w := seed(t)
	personal := w.moveToPersonal(t)
	check := func(scope uuid.UUID, want datacheck.ObjectSet) {
		t.Helper()
		m, _, _ := w.run(t, scope.String(), true)
		if got := findings(m.Objects.Workspaces[scope.String()]); got != want || m.Objects.Other != nil || len(m.Objects.Workspaces) != 1 {
			t.Fatalf("%+v in %+v, want %+v", got, m.Objects, want)
		}
	}
	// The missing object, named only by the workspace out of scope, is
	// counted under the prefix.
	check(w.tenant, datacheck.ObjectSet{HashMismatch: 1, NotInDatabase: 2, NamedElsewhere: 1, Missing: 1})
	check(personal, datacheck.ObjectSet{Missing: 1, OutsidePrefix: 2, OutsideRecorded: 2})
	w.bucket.put(w.mediaKey, []byte("short"))
	check(personal, datacheck.ObjectSet{Missing: 1, SizeMismatch: 1, HashMismatch: 1, OutsidePrefix: 2, OutsideRecorded: 2})
}

// TestAMoveFromADeletedWorkspace: the workspace a number came from may be
// gone; its prefix still holds the number's objects.
func TestAMoveFromADeletedWorkspace(t *testing.T) {
	w := seed(t)
	gone, body := uuid.New(), []byte("bytes of a moved number")
	sum := sha256.Sum256(body)
	key := media.ObjectKey(gone, sum[:])
	w.bucket.put(key, body)
	w.exec(t, w.other, `INSERT INTO storage_objects (tenant_id, object_key, bytes) VALUES ($1, $2, $3)`, w.other, key, len(body))
	w.exec(t, gone, `INSERT INTO device_transfers (device_id, source_workspace_id, target_workspace_id, actor_id) VALUES ($1, $2, $3, $4)`,
		w.orphan, gone, w.other, w.owner)
	m, _, _ := w.run(t, "", true)
	// The seed's stray object is the other finding under no workspace.
	if got, want := findings(m.Objects.Other), (datacheck.ObjectSet{Unrecognised: 1, NotInDatabase: 2, NamedElsewhere: 1}); got != want {
		t.Fatalf("under no workspace: %+v, want %+v", got, want)
	}
	if s := m.Objects.Workspaces[w.other.String()]; s.OutsideRecorded != 1 || s.Problems() != 0 {
		t.Fatalf("the workspace it moved to: %+v", s)
	}
}

// TestAMoveOfManyKeys: the two workspaces' keys under one prefix each come
// from their own cursor, batch after batch, each under its own workspace's
// scope, and merge in the listing's order.
func TestAMoveOfManyKeys(t *testing.T) {
	w := seed(t)
	personal := w.moveToPersonal(t)
	const each = 2500
	// Alternate hashes: even ones stayed, odd ones moved.
	for i, ws := range []uuid.UUID{w.tenant, personal} {
		w.exec(t, ws, `INSERT INTO storage_objects (tenant_id, object_key, bytes)
			SELECT $1, $2::text || '/' || left(h, 2) || '/' || h, 1
			FROM (SELECT encode(sha256((2*n+$3)::text::bytea), 'hex') AS h FROM generate_series(0, $4 - 1) AS n) x`, ws, w.tenant, i, each)
	}
	for n := range 2 * each {
		name := sha256.Sum256([]byte(strconv.Itoa(n)))
		w.bucket.put(media.ObjectKey(w.tenant, name[:]), []byte("x"))
	}
	m, _, _ := w.run(t, "", true)
	team, dest := m.Objects.Workspaces[w.tenant.String()], m.Objects.Workspaces[personal.String()]
	if team.Count != 2*each+2 || team.NotInDatabase != each+2 || team.NamedElsewhere != each+1 || team.NoMediaRow != each || team.Missing != 0 || team.SizeMismatch != 0 {
		t.Fatalf("the workspace it left: %+v", team)
	}
	if got, want := findings(dest), (datacheck.ObjectSet{Missing: 1, NoMediaRow: each, OutsidePrefix: each + 2, OutsideRecorded: each + 2}); got != want {
		t.Fatalf("the workspace it moved to: %+v, want %+v", got, want)
	}
}
