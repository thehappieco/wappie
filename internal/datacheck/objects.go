package datacheck

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"whatserver2/internal/blob"
	"whatserver2/internal/pg"
)

// ObjectStore is what the object check needs of the bucket: a listing
// (resumable after a key, "" from the first) and a read. *blob.Store is
// one. Nothing here can write.
type ObjectStore interface {
	List(ctx context.Context, prefix, after string, fn func(blob.ObjectInfo) error) error
	Get(ctx context.Context, key string) (io.ReadCloser, int64, error)
}

// retryPauses are the pauses before each retry of a listing or an object
// read that failed: one transient error from the bucket, its network or a
// restart of MinIO must not end a run that reads the whole bucket for
// hours. The read client itself never retries (blob.New). A listing
// resumes after the last key it gave; a read starts the object over.
var retryPauses = []time.Duration{time.Second, 5 * time.Second, 30 * time.Second, 2 * time.Minute}

// retryable says whether a failed read is worth another try: not when the
// run is ending or the object is not there.
func retryable(ctx context.Context, err error) bool {
	return ctx.Err() == nil && !errors.Is(err, blob.ErrNotFound)
}

func pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// listResuming lists prefix through fn, resuming after the last key fn
// took when the listing fails, up to len(retryPauses) failures in a row.
// An error of fn's own ends it at once.
func listResuming(ctx context.Context, src ObjectStore, prefix string, fn func(blob.ObjectInfo) error) error {
	last, failures := "", 0
	for {
		var fnErr error
		err := src.List(ctx, prefix, last, func(o blob.ObjectInfo) error {
			if err := fn(o); err != nil {
				fnErr = err
				return err
			}
			last, failures = o.Key, 0
			return nil
		})
		switch {
		case fnErr != nil:
			return fnErr
		case err == nil || !retryable(ctx, err) || failures >= len(retryPauses):
			return err
		}
		if err := pause(ctx, retryPauses[failures]); err != nil {
			return err
		}
		failures++
	}
}

// ObjectOutput are the object check's files, each optional. Sums gets one
// line per object in sha256sum's format ("<sha256>  <key>"), the format of
// backup.sh's SHA256SUMS; Sizes one "<size>  <key>" line per object, in the
// same order.
type ObjectOutput struct {
	Sums  io.Writer
	Sizes io.Writer
}

// keyBatch is how many database keys the check holds at a time.
const keyBatch = 1000

// CheckObjects lists every object under the manifest's scope (the whole
// bucket, or one workspace's prefix), reads each one through the store and
// hashes its bytes, checks each content-addressed key against its hash, and
// cross-checks the listing with the storage_objects and media.object_key
// rows of tx both ways. Its memory is bounded: the listing streams page by
// page, each object streams through the hash, and the database's keys
// stream through cursors in the same transaction, merged in key order.
//
// A number's move leaves its objects under the prefix of the workspace it
// left (docs/object-prefixes.md). Where device_transfers records a move from
// S to T, T's keys under S's prefix take part in S's merge: they are looked
// for, hashed and measured like any other, counted in both sets
// (NamedElsewhere, OutsideRecorded), and are no problem of either. A key
// under another workspace's prefix with no such record stays one.
//
// It fills m.Objects and writes out's files; it writes nothing else.
func CheckObjects(ctx context.Context, tx pgx.Tx, src ObjectStore, m *Manifest, out ObjectOutput) error {
	prefix := ""
	if m.Scope != "all" {
		prefix = m.Scope + "/"
	}
	o := &Objects{Prefix: prefix, Workspaces: map[string]*ObjectSet{}}
	digests := map[*ObjectSet]*digest{}
	set := func(key string) *ObjectSet {
		ws, _, ok := strings.Cut(key, "/")
		if _, known := m.Workspaces[ws]; ok && known {
			s := o.Workspaces[ws]
			if s == nil {
				s = &ObjectSet{}
				o.Workspaces[ws] = s
				digests[s] = newDigest()
			}
			return s
		}
		if o.Other == nil {
			o.Other = &ObjectSet{}
			digests[o.Other] = newDigest()
		}
		return o.Other
	}
	// Every workspace in scope shows its set, empty or not.
	for ws := range m.Workspaces {
		set(ws + "/")
	}
	moved, err := recordedMoves(ctx, tx, m)
	if err != nil {
		return err
	}
	// named is the set of a workspace whose row names a key: its own, or,
	// out of the scope, that of the key's prefix.
	named := func(ws, key string) *ObjectSet {
		if _, known := m.Workspaces[ws]; known {
			return set(ws + "/")
		}
		return set(key)
	}
	keys := newDBKeys(tx, m, moved, set)
	head, err := keys.next(ctx)
	if err != nil {
		return err
	}
	advance := func() error {
		var err error
		head, err = keys.next(ctx)
		return err
	}
	missing := func() error {
		for _, ws := range head.workspaces {
			named(ws, head.key).Missing++
		}
		return advance()
	}
	err = listResuming(ctx, src, prefix, func(obj blob.ObjectInfo) error {
		for head != nil && head.key < obj.Key {
			if err := missing(); err != nil {
				return err
			}
		}
		sum, n, err := hashObject(ctx, src, obj.Key)
		if err != nil {
			return err
		}
		s := set(obj.Key)
		s.Count++
		s.Bytes += n
		o.Total.Count++
		o.Total.Bytes += n
		size := strconv.FormatInt(n, 10)
		digests[s].add(&obj.Key)
		digests[s].add(&size)
		digests[s].add(&sum)
		switch addressed(obj.Key) {
		case keyHashed:
			if !strings.HasSuffix(obj.Key, "/"+sum) {
				s.HashMismatch++
			}
		case keyUnhashed:
			s.Unchecked++
		default:
			s.Unrecognised++
		}
		if n != obj.Size {
			s.SizeMismatch++
		}
		if head != nil && head.key == obj.Key {
			if head.sizeDiffers(n) {
				s.SizeMismatch++
			}
			if !head.own {
				s.NotInDatabase++
				s.NamedElsewhere++
			}
			if err := advance(); err != nil {
				return err
			}
		} else {
			s.NotInDatabase++
		}
		return writeLines(out, sum, size, obj.Key)
	})
	if err != nil {
		return fmt.Errorf("datacheck: objects: %w", err)
	}
	for head != nil {
		if err := missing(); err != nil {
			return err
		}
	}
	if m.Scope != "all" {
		if err := checkMovedIn(ctx, tx, src, m.Scope, moved, set(prefix)); err != nil {
			return fmt.Errorf("datacheck: objects: %w", err)
		}
	}
	for s, d := range digests {
		s.Listing = d.sum()
	}
	m.Objects = o
	return nil
}

// hashObject reads one object through the store and returns the hex
// SHA-256 of its bytes and how many there were, reading it again from the
// start after a failure, up to len(retryPauses) times.
func hashObject(ctx context.Context, src ObjectStore, key string) (string, int64, error) {
	for i := 0; ; i++ {
		sum, n, err := hashObjectOnce(ctx, src, key)
		if err == nil || !retryable(ctx, err) || i >= len(retryPauses) {
			return sum, n, err
		}
		if err := pause(ctx, retryPauses[i]); err != nil {
			return "", 0, err
		}
	}
}

func hashObjectOnce(ctx context.Context, src ObjectStore, key string) (string, int64, error) {
	r, _, err := src.Get(ctx, key)
	if err != nil {
		return "", 0, fmt.Errorf("read %s: %w", key, err)
	}
	defer r.Close() //nolint:errcheck // read only; the hash is what matters
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return "", 0, fmt.Errorf("read %s: %w", key, err)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

type keyForm int

const (
	keyOther keyForm = iota
	keyHashed
	keyUnhashed
)

// addressed tells a content-addressed key (media.ObjectKey:
// "<workspace>/<first two hex>/<sha256 hex>") from an unhashed one
// ("<workspace>/unhashed/...") and from anything else.
func addressed(key string) keyForm {
	parts := strings.Split(key, "/")
	if len(parts) != 3 {
		return keyOther
	}
	if parts[1] == "unhashed" {
		return keyUnhashed
	}
	h := parts[2]
	if len(h) != 2*sha256.Size || parts[1] != h[:2] {
		return keyOther
	}
	if _, err := hex.DecodeString(h); err != nil || strings.ToLower(h) != h {
		return keyOther
	}
	return keyHashed
}

// writeLines writes one object's lines. A key holding a backslash or a
// line break is written as sha256sum writes such a name: the line starts
// with a backslash and the name is escaped.
func writeLines(out ObjectOutput, sum, size, key string) error {
	lead := ""
	if strings.ContainsAny(key, "\\\n\r") {
		lead = "\\"
		key = strings.NewReplacer("\\", "\\\\", "\n", "\\n", "\r", "\\r").Replace(key)
	}
	if out.Sums != nil {
		if _, err := io.WriteString(out.Sums, lead+sum+"  "+key+"\n"); err != nil {
			return err
		}
	}
	if out.Sizes != nil {
		if _, err := io.WriteString(out.Sizes, lead+size+"  "+key+"\n"); err != nil {
			return err
		}
	}
	return nil
}

// checkMovedIn reads the objects one workspace's rows name under the
// prefix of a workspace its numbers came from. A one-workspace listing does
// not reach them, and a key is accepted as moved only when its object was
// read: one gone, altered or of another size is counted in s.
func checkMovedIn(ctx context.Context, tx pgx.Tx, src ObjectStore, ws string, moved []move, s *ObjectSet) error {
	for _, mv := range moved {
		if mv.target != ws {
			continue
		}
		keys := &keyStream{tx: tx, tenant: ws, prefix: mv.source, cursor: "datacheck_moved_in"}
		for {
			k, err := keys.peek(ctx)
			if err != nil {
				return err
			}
			if k == nil {
				break
			}
			keys.pop()
			sum, n, err := hashObject(ctx, src, k.key)
			if errors.Is(err, blob.ErrNotFound) {
				s.Missing++
				continue
			}
			if err != nil {
				return err
			}
			if addressed(k.key) == keyHashed && !strings.HasSuffix(k.key, "/"+sum) {
				s.HashMismatch++
			}
			if k.sizeDiffers(n) {
				s.SizeMismatch++
			}
		}
	}
	return nil
}

// move is a recorded move of one or more numbers: from source to target.
type move struct{ source, target string }

// recordedMoves are the pairs of workspaces device_transfers records a move
// between, each workspace in scope being one side of it, in order. The
// record is per number and goes with it; the pair is what matters here, since
// a workspace stores a file once: another of its numbers that receives the
// same file names the object the move brought (store.Media.AdoptExisting).
func recordedMoves(ctx context.Context, tx pgx.Tx, m *Manifest) ([]move, error) {
	var out []move
	for _, id := range sortedKeys(m.Workspaces) {
		if err := scopeTo(ctx, tx, id); err != nil {
			return nil, err
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT source_workspace_id::text, target_workspace_id::text FROM device_transfers
			WHERE $1::uuid IN (source_workspace_id, target_workspace_id) AND source_workspace_id <> target_workspace_id`, id)
		if err != nil {
			return nil, fmt.Errorf("datacheck: objects: moves: %w", err)
		}
		pairs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (move, error) {
			var mv move
			err := row.Scan(&mv.source, &mv.target)
			return mv, err
		})
		if err != nil {
			return nil, fmt.Errorf("datacheck: objects: moves: %w", err)
		}
		for _, mv := range pairs {
			if !slices.Contains(out, mv) {
				out = append(out, mv)
			}
		}
	}
	slices.SortFunc(out, func(a, b move) int {
		return strings.Compare(a.source+a.target, b.source+b.target)
	})
	return out, nil
}

func scopeTo(ctx context.Context, tx pgx.Tx, tenant string) error {
	if _, err := tx.Exec(ctx, `SELECT set_config($1, $2, true)`, pg.TenantGUC, tenant); err != nil {
		return fmt.Errorf("datacheck: objects: scope: %w", err)
	}
	return nil
}

// dbKey is one object key the database names, with what names it.
type dbKey struct {
	key                string
	storage, media     bool
	storageBytes       *int64
	mediaMin, mediaMax *int64
}

func (k *dbKey) sizeDiffers(n int64) bool {
	for _, v := range []*int64{k.storageBytes, k.mediaMin, k.mediaMax} {
		if v != nil && *v != n {
			return true
		}
	}
	return false
}

// namedKey is one object key and every workspace whose rows name it.
type namedKey struct {
	key        string
	workspaces []string
	// own is whether the workspace the key's prefix names is one of them.
	own  bool
	rows []dbKey
}

func (k *namedKey) sizeDiffers(n int64) bool {
	return slices.ContainsFunc(k.rows, func(r dbKey) bool { return r.sizeDiffers(n) })
}

// dbKeys streams the database's object keys in key order: prefix by prefix
// in id order (every key under one starts with its id and a slash, so that
// is the listing's order too). Under each prefix it merges the workspace's
// own keys with those of the workspaces its numbers moved to.
type dbKeys struct {
	tx       pgx.Tx
	m        *Manifest
	moved    []move
	prefixes []string
	at       int
	open     []*keyStream
	set      func(string) *ObjectSet
}

func newDBKeys(tx pgx.Tx, m *Manifest, moved []move, set func(string) *ObjectSet) *dbKeys {
	d := &dbKeys{tx: tx, m: m, moved: moved, set: set, prefixes: sortedKeys(m.Workspaces)}
	// A workspace deleted since its number moved still names a prefix.
	for _, mv := range moved {
		if m.Scope == "all" && !slices.Contains(d.prefixes, mv.source) {
			d.prefixes = append(d.prefixes, mv.source)
		}
	}
	slices.Sort(d.prefixes)
	return d
}

// next returns the next key, or nil after the last.
func (d *dbKeys) next(ctx context.Context) (*namedKey, error) {
	for {
		var out *namedKey
		var from []*keyStream
		for _, s := range d.open {
			k, err := s.peek(ctx)
			if err != nil {
				return nil, err
			}
			switch {
			case k == nil || out != nil && k.key > out.key:
				continue
			case out == nil || k.key < out.key:
				out, from = &namedKey{key: k.key}, nil
			}
			from = append(from, s)
			out.workspaces = append(out.workspaces, s.tenant)
			out.own = out.own || s.tenant == s.prefix
			out.rows = append(out.rows, *k)
		}
		if out != nil {
			for _, s := range from {
				s.pop()
			}
			return out, nil
		}
		if d.at >= len(d.prefixes) {
			return nil, nil
		}
		d.openPrefix(d.prefixes[d.at])
		d.at++
	}
}

// openPrefix starts the streams of one prefix; those before it have ended.
func (d *dbKeys) openPrefix(prefix string) {
	d.open = nil
	add := func(tenant string, seen func(dbKey, bool)) {
		d.open = append(d.open, &keyStream{tx: d.tx, tenant: tenant, prefix: prefix,
			cursor: "datacheck_keys_" + strconv.Itoa(len(d.open)), seen: seen})
	}
	if _, known := d.m.Workspaces[prefix]; known {
		s := d.set(prefix + "/")
		add(prefix, func(k dbKey, inside bool) {
			if !inside {
				s.OutsidePrefix++
				source, _, _ := strings.Cut(k.key, "/")
				if !slices.Contains(d.moved, move{source: source, target: prefix}) {
					return
				}
				s.OutsideRecorded++
			}
			if !k.storage {
				s.NoStorageRow++
			}
			if !k.media {
				s.NoMediaRow++
			}
		})
	}
	for _, mv := range d.moved {
		if mv.source == prefix {
			add(mv.target, nil)
		}
	}
}

// keyStream streams the keys tenant's rows name under prefix, in key order,
// through a cursor of its own. Several are open at once, and a plan that
// streams its rows applies the policies at each FETCH, so each statement
// runs under the tenant's own scope.
type keyStream struct {
	tx             pgx.Tx
	tenant, prefix string
	cursor         string
	// seen, when set, is told every key of the tenant, and whether it is
	// under prefix: only such keys are streamed.
	seen         func(k dbKey, inside bool)
	opened, done bool
	buf          []dbKey
}

const keysQuery = ` NO SCROLL CURSOR FOR
	SELECT k, bool_or(s), bool_or(md), max(sb), min(ms), max(ms) FROM (
		SELECT object_key AS k, true AS s, false AS md, bytes AS sb, NULL::bigint AS ms FROM storage_objects
		 WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
		UNION ALL
		SELECT object_key, false, true, NULL::bigint, object_size FROM media
		 WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND object_key IS NOT NULL) x
	GROUP BY k ORDER BY k COLLATE "C"`

// peek returns the next key without taking it, or nil after the last.
func (s *keyStream) peek(ctx context.Context) (*dbKey, error) {
	for len(s.buf) == 0 && !s.done {
		if err := s.fetch(ctx); err != nil {
			return nil, err
		}
	}
	if len(s.buf) == 0 {
		return nil, nil
	}
	return &s.buf[0], nil
}

func (s *keyStream) pop() { s.buf = s.buf[1:] }

// fetch reads the next batch of the cursor, opening it first and closing it
// at its end.
func (s *keyStream) fetch(ctx context.Context) error {
	if err := scopeTo(ctx, s.tx, s.tenant); err != nil {
		return err
	}
	if !s.opened {
		if _, err := s.tx.Exec(ctx, `DECLARE `+s.cursor+keysQuery); err != nil {
			return fmt.Errorf("datacheck: objects: keys: %w", err)
		}
		s.opened = true
	}
	rows, err := s.tx.Query(ctx, `FETCH `+strconv.Itoa(keyBatch)+` FROM `+s.cursor)
	if err != nil {
		return fmt.Errorf("datacheck: objects: keys: %w", err)
	}
	n := 0
	for rows.Next() {
		n++
		var k dbKey
		if err := rows.Scan(&k.key, &k.storage, &k.media, &k.storageBytes, &k.mediaMin, &k.mediaMax); err != nil {
			rows.Close()
			return fmt.Errorf("datacheck: objects: keys: %w", err)
		}
		inside := strings.HasPrefix(k.key, s.prefix+"/")
		if s.seen != nil {
			s.seen(k, inside)
		}
		if inside {
			s.buf = append(s.buf, k)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("datacheck: objects: keys: %w", err)
	}
	if n == 0 {
		if _, err := s.tx.Exec(ctx, `CLOSE `+s.cursor); err != nil {
			return fmt.Errorf("datacheck: objects: keys: %w", err)
		}
		s.done = true
	}
	return nil
}
