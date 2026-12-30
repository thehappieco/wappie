package membership

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	kc "github.com/thehappieco/kit/contract"
	"github.com/thehappieco/kit/contract/contracttest"
	kitvectors "github.com/thehappieco/kit/vectors"

	"whatserver2/internal/membership/membershiptest"
	"whatserver2/internal/store"
)

// The recovery's notice on the wire (kit v0.13.0, DS64).

// wireV013Sum is wire-v013.json's sha256: a kit bump that changes the file
// is seen here first.
const wireV013Sum = "b4e35692fc59db748970ab5655462901c15196ed5b3d64d95257100b95bc3317"

// TestRecoveryNoticeVectors runs each person's document of wire-v013.json
// through the rule Wappie sends by (personRule), and each valid one of
// Wappie's through its renderer: a store's row with the same facts comes out
// as the vector's notice, byte for byte once compacted.
func TestRecoveryNoticeVectors(t *testing.T) {
	raw, err := fs.ReadFile(kitvectors.FS, "platform/contract-v1/wire-v013.json")
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != wireV013Sum {
		t.Errorf("wire-v013.json: sha256 %x, pinned %s", sum, wireV013Sum)
	}
	var v struct {
		Kind    string `json:"kind"`
		Persons []struct {
			Name  string          `json:"name"`
			Value json.RawMessage `json:"value"`
			Valid bool            `json:"valid"`
		} `json:"persons"`
	}
	readVectors(t, "wire-v013.json", &v)
	if v.Kind != "wire-v013" || len(v.Persons) < 24 {
		t.Fatalf("not the v0.13.0 vectors: %q, %d", v.Kind, len(v.Persons))
	}
	rendered := 0
	for _, c := range v.Persons {
		t.Run(c.Name, func(t *testing.T) {
			var doc kc.PersonSettingsDoc
			err := json.Unmarshal(c.Value, &doc)
			why := ""
			if err == nil {
				why, err = personRule(doc)
			}
			if (err == nil && why == "") != c.Valid {
				t.Fatalf("%q %v, want valid %v", why, err, c.Valid)
			}
			if !c.Valid || doc.App != App {
				return
			}
			var data kc.WappiePersonSettings
			if err := json.Unmarshal(doc.Data, &data); err != nil {
				t.Fatal(err)
			}
			for _, want := range data.Notices {
				if want.Code != kc.NoticeCredentialsRevoked {
					continue
				}
				var p kc.CredentialsRevokedParams
				if err := json.Unmarshal(want.Params, &p); err != nil {
					t.Fatal(err)
				}
				id, err := strconv.ParseInt(want.ID, 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				row, err := noticeRow(store.ContractNotice{ID: id, Kind: store.NoticeCredentialsRevoked, RaisedAt: want.At.Time,
					Recovery: &store.RecoveryNotice{RecoveredAt: p.RecoveredAt.Time, Version: want.Version, Counts: store.RecoveryCounts{
						Sessions: p.Sessions, APIKeys: p.APIKeys, Assistants: p.Assistants, AIConnections: p.AIConnections,
						AIProviderKeys: p.AIProviderKeys, ServiceAccounts: p.ServiceAccounts, ServiceAccountsKept: p.ServiceAccountsKept,
						Invitations: p.Invitations}}}, want.At.Time)
				if err != nil || !noticeSendable(uuid.MustParse(doc.Sub), row) {
					t.Fatalf("rendered: %+v %v", row, err)
				}
				got, err := json.Marshal(row)
				if err != nil {
					t.Fatal(err)
				}
				exact, err := json.Marshal(want)
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != string(exact) {
					t.Errorf("rendered\n%s, want\n%s", got, exact)
				}
				rendered++
			}
		})
	}
	if rendered < 5 {
		t.Errorf("%d notices rendered", rendered)
	}
	if store.NoticeCredentialsRevoked != kc.NoticeCredentialsRevoked {
		t.Errorf("the store's kind is %q, the kit's code %q", store.NoticeCredentialsRevoked, kc.NoticeCredentialsRevoked)
	}
}

// A notice of the kind with nothing to say it by is refused, not sent empty.
func TestRecoveryNoticeWithNoFacts(t *testing.T) {
	if row, err := noticeRow(store.ContractNotice{ID: 1, Kind: store.NoticeCredentialsRevoked}, time.Now()); err == nil {
		t.Fatalf("rendered: %+v", row)
	}
}

// TestRecoveryNoticeSwitchEndToEnd: off, the platform has a document that
// says nothing of a stored notice, and is not truncated; on, it gets the
// notice, and a dismiss by command takes it off; off again, the one that
// was sent is sent again without it, and only then does the status say so.
func TestRecoveryNoticeSwitchEndToEnd(t *testing.T) {
	w := newSnapshotWorld(t)
	ctx := context.Background()
	w.settingsOn(t, store.SettingsOn)
	raise := func() string {
		t.Helper()
		var id int64
		if err := w.pool.QueryRow(ctx, `INSERT INTO contract_person_notices (user_id, kind, at, counts)
			VALUES ($1, 'credentials_revoked', clock_timestamp(), '{"sessions": 2}') RETURNING id`, w.owner).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return strconv.FormatInt(id, 10)
	}
	shown := func() (ids []string, truncated, ok bool) {
		doc, ok := w.fake.PersonSettings("wappie", w.sub.String())
		if !ok {
			return nil, false, false
		}
		var data kc.WappiePersonSettings
		if err := json.Unmarshal(doc.Data, &data); err != nil {
			t.Fatal(err)
		}
		for _, n := range data.Notices {
			ids = append(ids, n.ID)
		}
		return ids, doc.Truncated, true
	}
	shows := func(what string, want ...string) {
		t.Helper()
		eventually(t, soon, what, func() bool {
			ids, truncated, ok := shown()
			return ok && !truncated && len(ids) == len(want) && (len(want) == 0 || ids[0] == want[0])
		})
	}
	turn := func(mode string) {
		t.Helper()
		if _, err := w.contract.SetRecoveryNotice(ctx, mode); err != nil {
			t.Fatal(err)
		}
	}
	first := raise()
	run(t, w.settingsLeader(w.members, &membershiptest.Logs{}, settingsTimes()))
	shows("the document, off")

	turn(store.RecoveryNoticeOn)
	shows("the notice, on", first)
	if _, err := w.fake.IssueCommand("wappie", contracttest.CommandSpec{Actor: w.sub.String(), Kind: kc.OpPersonNoticesDismiss,
		Params: json.RawMessage(`{"notices":[{"id":"` + first + `","version":1}]}`)}); err != nil {
		t.Fatal(err)
	}
	shows("the notice dismissed")
	second := raise()
	shows("another notice, on", second)

	turn(store.RecoveryNoticeOff)
	eventually(t, soon, "every document sent again without it", func() bool {
		st, err := w.contract.RecoveryNoticeStatus(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(st.Carrying) > 0 {
			return false
		}
		// The status never runs ahead of the platform.
		if ids, _, ok := shown(); !ok || len(ids) != 0 {
			t.Fatalf("no document is listed, and the platform holds %v", ids)
		}
		return st.Mode == store.RecoveryNoticeOff && st.Unseen == 1 && st.Following
	})
}

// An account document's address_book, new in kit v0.13.0, is not stored:
// what Wappie keeps of a document is what it kept with the kit before. A
// malformed one, since kit v0.14.0, reads as absent and leaves the rest of
// the document to count, a revocation in it among them; any other member is
// held as strictly as ever (DS64).
func TestAddressBookIsNotStored(t *testing.T) {
	const doc = `{"v":1,"type":"account","app":"wappie","sub":"0190a1b2-1111-7222-8333-444455556666",
		"generation":"0190a1b2-1111-7222-8333-444455556667","version":3,"status":"closed","disabled_at":null,
		"sessions_revoked_at":null,"credentials_revoked_at":null,"workspaces":[]`
	read := func(more string) (kc.AccountDoc, error) {
		var d kc.AccountDoc
		err := json.Unmarshal([]byte(doc+more+`}`), &d)
		if err == nil {
			err = d.Validate()
		}
		return d, err
	}
	stored := func(more string) string {
		t.Helper()
		d, err := read(more)
		if err != nil {
			t.Fatal(err)
		}
		out, err := DocOf(d)
		if err != nil {
			t.Fatal(err)
		}
		return string(out.Raw)
	}
	const book = `,"address_book":{"book_id":"0190a1b2-1111-7222-8333-444455556668","grant_id":"0190a1b2-1111-7222-8333-444455556669","state":"allowed"}`
	if d, err := read(book); err != nil || d.AddressBook == nil {
		t.Fatalf("the kit reads no address_book: %+v %v", d.AddressBook, err)
	}
	if with, without := stored(book), stored(""); with != without || strings.Contains(with, "address_book") {
		t.Errorf("stored with an address_book\n%s, without\n%s", with, without)
	}
	for name, bad := range map[string]string{
		"a bad id":         `,"address_book":{"book_id":"x"}`,
		"another type":     `,"address_book":"allowed"`,
		"an unknown state": strings.Replace(book, "allowed", "perhaps", 1),
		"given twice":      book + book,
	} {
		d, err := read(bad)
		if err != nil || d.AddressBook != nil || !d.AddressBookMalformed {
			t.Errorf("%s: DS64 says a malformed address_book reads as absent, and is told: %+v, malformed %v, %v", name, d.AddressBook, d.AddressBookMalformed, err)
			continue
		}
		if with, without := stored(bad), stored(""); with != without {
			t.Errorf("%s: stored\n%s, without\n%s", name, with, without)
		}
	}
	if _, err := read(`,"address_book":{"book_id":"x"},"sessions_revoked_at":"yesterday"`); err == nil {
		t.Error("a malformed address_book let another malformed member through")
	}
}
