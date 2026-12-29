package membership

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	kc "github.com/thehappieco/kit/contract"
	"go.mau.fi/whatsmeow/types"

	"whatserver2/internal/relink"
	"whatserver2/internal/store"
	"whatserver2/internal/wa"
)

// The numbers section (the spec's 14.3; the kit's NumbersSettings): what
// Wappie's own tables say of one platform workspace's numbers, in the
// console's terms. A row carries no label (a number's label lives in the
// snapshot), no byte count (null until the privacy text names it), no
// move_out preview (null while accepts lacks item.move_out), and its
// can_relink (kit v0.11.0) by the relink's own table (canRelink).

// NumberLooks is what the leader's process knows of a registration that
// is not in the database: whether a pairing of it runs now, and whether
// the process holds it at all (running, pairing, reserved or stopped and
// not yet released). The registry (*wa.Registry) is one; nil means none
// runs and none may be retried.
type NumberLooks interface {
	PairingSince(id string) (time.Time, bool)
	Holds(id string) bool
}

// runs are the kinds this binary runs per section in the mode on: the
// numbers kinds, item.sync_now among them since the socket's frame asks a
// person's Read too, as its runner does (the platform's answer 4, DS13),
// the three flags kinds (step 12b, DS46: listed from the release that
// carries them, with no switch), item.relink (kit v0.11.0, listed with no
// switch since the platform's release that knows it is live: the spec's
// 14 lets an app list a kind only then), and the person's two. A
// contract item.move_out has no runner here. Once it has one, a relink
// meanwhile is workspace_busy, as with Wappie's own transfer (DS56). The
// move itself, while a relink of its number pairs, answers item_busy,
// judged before state_changed (Runner.busy's retry_after), only once the
// platform's release that knows item_busy on item.move_out is live (the
// spec's compatibility rule), and workspace_busy before that. Wappie's own
// socket transfer is not on the contract wire and keeps item_busy.
// Wappie Cloud's kinds (installation.add, installation.rename,
// licence.release; R7) never enter runs: Cloud runs them from the shared
// ledger, the leader answers them only kind_not_accepted while Cloud is
// stale or off, and their section's accepts are Cloud's own
// (sendInstallations).
var runs = map[string][]string{
	kc.SectionNumbers: {kc.OpItemRename, kc.OpItemSyncStop, kc.OpItemSyncResume, kc.OpItemSyncNow, kc.OpItemRegistrationDelete,
		kc.OpItemFlagsRaise, kc.OpItemFlagsDrop, kc.OpItemAccessRemove, kc.OpItemRelink},
	kc.SectionPerson: {kc.OpPersonNoticesDismiss, kc.OpPersonSignOutEverywhere},
	// R4's (integrations.go): the AI kinds, all three tightenings.
	kc.SectionIntegrations: {kc.OpAIProviderKeyDelete, kc.OpAIIntegrationNarrow, kc.OpAIIntegrationRevoke},
	// R5's (mcp.go): the MCP kinds, connection_seen, send_resume and
	// switch_on of them no tightenings.
	kc.SectionMCP: {kc.OpMCPConnectionRevoke, kc.OpMCPConnectionSeen, kc.OpMCPSendPause, kc.OpMCPSendResume, kc.OpMCPSwitchOn,
		kc.OpMCPSwitchOff, kc.OpMCPLegacyTokenRevoke},
}

// accepts are the kinds the settings mode lets this binary run for
// section (kc.SectionPerson for a person's document): none while it only
// reads, never null.
func accepts(mode, section string) []string {
	if mode != store.SettingsOn {
		return []string{}
	}
	return append([]string{}, runs[section]...)
}

// assistantSection reports whether section is one the assistants switch
// holds: integrations or mcp (0056).
func assistantSection(section string) bool {
	return section == kc.SectionIntegrations || section == kc.SectionMCP
}

// acceptsUnder are accepts under the assistants switch as well: none for
// integrations or mcp while it is off, never null.
func acceptsUnder(mode, assistants, section string) []string {
	if assistantSection(section) && assistants != store.AssistantsOn {
		return []string{}
	}
	return accepts(mode, section)
}

// runsNow are the kinds R0 lets a row of section run: acceptsUnder, but
// for a row delivered again, which the settings mode alone judges. Such a
// row comes only after Wappie's own restore and is never issued again, so
// with the switch off it would wait forever (againWaits), and 0056's
// down-step would refuse for it: the switch never holds a restore's
// tightening back (the plan's 4.1).
func runsNow(mode, assistants, section string, again bool) []string {
	if again {
		return accepts(mode, section)
	}
	return acceptsUnder(mode, assistants, section)
}

// pendingOf is a registration's row as the leader's process sees it: a
// pairing under way, and whether the retry act may start one, by the
// retry's own rules (the socket's device.pair with resume): no pairing
// held here, and a key to keep.
func pendingOf(p store.ContractPending, looks NumberLooks) kc.PendingRegistration {
	row := kc.PendingRegistration{ID: p.ID.String(), CreatedAt: kc.T(p.CreatedAt)}
	if looks == nil {
		return row
	}
	_, row.Pairing = looks.PairingSince(row.ID)
	row.CanRetry = !row.Pairing && !looks.Holds(row.ID) && p.Epoch > 0
	return row
}

// numberRow is one number's row. read_only is the spec's (logged out or
// banned), a deleted number's (the platform's commitment), and a number
// with no identity stored (it connected for a pairing that never linked,
// or, rarely, Wappie failed to save the identity of one that did): Wappie
// holds no session it could start for it from what it stored, which the
// spec's read_only code names ("no session to the number"). Its sync now
// is not_linked, and a pause of it could not be lifted from the console
// (can_resume false, the resume state_changed), so the console holds both
// back, as on a logged-out number. In Wappie its start, its pairing retry
// (it connected) and its relink (no identity to compare) all refuse it:
// an owner deletes it and links the phone as a new number.
//
// can_relink (kit v0.11.0) is always sent, true or false, never null:
// canRelink.
func numberRow(n store.ContractNumber, items []store.ContractNumber, looks NumberLooks) kc.NumberRow {
	loggedOut := n.Status == "logged_out"
	banned := n.Status == "banned"
	row := kc.NumberRow{ID: n.ID.String(), Connection: connectionOf(n), Capture: "on", RecoveryOpen: n.RecoveryOpen,
		ReadOnly: loggedOut || banned || n.Deleted || !n.Known}
	if n.LastConnectedAt != nil {
		at := kc.T(*n.LastConnectedAt)
		row.LastConnectedAt = &at
	}
	// A deleted number captures nothing whatever its pause says: no
	// console button shows before the platform's own guard (the platform's
	// answers, Wappie's commitment).
	if n.Paused || n.Deleted {
		row.Capture = "paused"
		row.PausedBy = pausedBy(n)
	}
	// One paused for no reader is resumed once a person holds its key, by
	// the resume's own rule (store.ErrNoReader), and one that waits for a
	// place once there is one for it (store.ErrCapacity).
	row.CanResume = n.Paused && !n.Deleted && n.Known && !loggedOut && !banned &&
		(n.PauseCause != store.PauseForNoReader || n.KeyHeld) && !n.NoPlace
	if n.Epoch > 0 {
		epoch := int64(n.Epoch)
		row.KeyEpoch = &epoch
	}
	can := canRelink(n, items, looks)
	row.CanRelink = &can
	return row
}

// canRelink is a row's can_relink: whether item.relink may link the
// number again now, by the relink's own table (relink.Judge), from what
// the section read with no side effect: the number live (a deleted one
// not recovered is false; a logged_out_deletion one recovered since may be
// true, the spec allowing it), not paired now and no move out of the
// workspace running (false while either runs: a retry on time, not a
// "cannot"; a move that has ended holds nothing, and its pause is one the
// relink lifts), logged
// out, both halves of its identity (a missing half filled from whatsmeow's
// map before, fillIdentities, as Check fills it), a key a person holds,
// its account held by no other live number of the section that is
// not logged out or banned (HeldElsewhere's rows, which the section lists
// whole), and a place for it if it waits for one. A hold of the process is read as passing: Check would release a
// stale one, never the listing (NumberLooks offers no ReleaseStale). False
// with no looks.
func canRelink(n store.ContractNumber, items []store.ContractNumber, looks NumberLooks) bool {
	if looks == nil || n.Deleted {
		return false
	}
	pn, lid := jidOf(n.PN), jidOf(n.LID)
	f := relink.Facts{Status: wa.Status(n.Status), MoveRunning: n.MoveRunning, PN: pn, LID: lid, Epoch: n.Epoch, KeyHeld: n.KeyHeld,
		NoPlace: n.NoPlace}
	f.PairingSince, f.Pairing = looks.PairingSince(n.ID.String())
	if relink.FullIdentity(pn, lid) {
		account := wa.Identity{PN: pn, LID: lid}
		for _, o := range items {
			if o.ID != n.ID && !o.Deleted && o.Status != string(wa.StatusLoggedOut) && o.Status != string(wa.StatusBanned) &&
				store.HoldsAccount(o.PN, o.LID, account) {
				f.HeldElsewhere = true
				break
			}
		}
	}
	return relink.Judge(f) == nil
}

// jidOf is a stored JID, non-AD; empty for "" or one that does not parse.
func jidOf(s string) types.JID {
	if s == "" {
		return types.JID{}
	}
	j, err := types.ParseJID(s)
	if err != nil {
		return types.JID{}
	}
	return j.ToNonAD()
}

// fillIdentities fills, in read's items, a half of a live logged-out
// number's identity it lacks from whatsmeow's map (book, nil for none), as
// the relink's Check fills it before its read_only: so can_relink and
// Check agree. A read of the map only, never a write.
func fillIdentities(ctx context.Context, read *store.ContractNumbers, book relink.PhoneBook) {
	if book == nil {
		return
	}
	for i, n := range read.Items {
		if n.Deleted || n.Status != string(wa.StatusLoggedOut) || (n.PN != "") == (n.LID != "") {
			continue
		}
		pn, lid, filled := relink.FillIdentity(ctx, book, jidOf(n.PN), jidOf(n.LID))
		if filled {
			read.Items[i].PN, read.Items[i].LID = pn.String(), lid.String()
		}
	}
}

// connectionOf is a number's connection code.
func connectionOf(n store.ContractNumber) string {
	switch {
	case n.Deleted && n.Status == "banned":
		return "banned"
	case n.Deleted:
		return "logged_out_deletion"
	case n.Status == "logged_out" && n.LogoutCause == "deletion":
		return "logged_out_deletion"
	case n.Status == "logged_out":
		return "logged_out_phone"
	case n.Status == "banned", n.Status == "pairing", n.Status == "online":
		return n.Status
	}
	return "offline"
}

// pausedBy is who paused a number, or null when its time or its actor is
// not known (DS7): the kit refuses a paused_by with no time, and one such
// row would refuse the whole section.
func pausedBy(n store.ContractNumber) *kc.PausedBy {
	if !n.Paused || n.PausedAt == nil || n.PausedByKind == "" {
		return nil
	}
	p := &kc.PausedBy{Kind: n.PausedByKind, At: kc.T(*n.PausedAt)}
	if n.PausedByKind != kc.ActorApp && n.PausedBySub != nil {
		sub := n.PausedBySub.String()
		p.Sub = &sub
	}
	return p
}

// numbersDoc is the numbers section of read, as the settings mode lets it
// be sent: its accepts the mode's, a list over its bound sent empty with
// truncated (never cut), and the data encoded with no HTML escaping. A
// workspace Wappie has no workspace for gets an empty section.
func numbersDoc(read store.ContractNumbers, mode string, looks NumberLooks) (kc.SettingsDoc, error) {
	return numbersDocOver(read, read.Items, mode, looks)
}

// numbersDocOver is numbersDoc with each row's can_relink judged over all,
// the rows the section measured: a section that left out a row the wire
// refuses still counts it toward HeldElsewhere, as the relink's Check
// counts every live row of the workspace.
func numbersDocOver(read store.ContractNumbers, all []store.ContractNumber, mode string, looks NumberLooks) (kc.SettingsDoc, error) {
	data := kc.NumbersSettings{CanLink: read.CanLink, StoragePaused: read.StoragePaused,
		Pending: []kc.PendingRegistration{}, Items: []kc.NumberRow{}}
	if !read.PendingOver {
		for _, p := range read.Pending {
			data.Pending = append(data.Pending, pendingOf(p, looks))
		}
	}
	if !read.ItemsOver {
		for _, n := range read.Items {
			data.Items = append(data.Items, numberRow(n, all, looks))
		}
	}
	raw, err := encodeData(data)
	if err != nil {
		return kc.SettingsDoc{}, err
	}
	snapshotSeq := read.SnapshotSeq
	return kc.SettingsDoc{V: kc.SettingsV, Type: kc.SettingsType, App: App, Section: kc.SectionNumbers, Producer: kc.ProducerWappie,
		WorkspaceID: read.Workspace.String(), StateSeq: read.Seq, SnapshotSeq: &snapshotSeq, MeasuredAt: kc.T(read.MeasuredAt),
		Truncated: read.Over(), Accepts: accepts(mode, kc.SectionNumbers), Data: raw}, nil
}

// numbersSection is read's numbers section as Wappie sends it, checked as
// the platform reads it (sectionRule). A row the wire refuses is left out,
// and the section goes truncated (the spec's 14.2, "A row the wire
// refuses": every row sent is whole and true); dropped names those rows.
// No database row makes one: only a bug of Wappie's does, which the sender
// logs at ERROR. why and rule say why a section is still not sent: one
// that fails with no row at all, or for a rule no row breaks alone (an
// item twice), or over the call's limit.
func numbersSection(read store.ContractNumbers, mode string, looks NumberLooks) (doc kc.SettingsDoc, dropped []uuid.UUID,
	why string, rule error) {
	doc, err := numbersDoc(read, mode, looks)
	why, rule = "encode", err
	if err == nil {
		if why, rule = sectionRule(doc); why == "" || why == "too_large" {
			return doc, nil, why, rule
		}
	}
	// Each row in a section with no other row: one the section refuses with
	// no row at all puts no row to blame.
	alone := read
	alone.Pending, alone.Items, alone.PendingOver, alone.ItemsOver = nil, nil, false, false
	passes := func(one store.ContractNumbers) bool {
		d, err := numbersDoc(one, mode, looks)
		return err == nil && d.Validate() == nil
	}
	if !passes(alone) {
		return doc, nil, why, rule
	}
	kept := read
	kept.Pending, kept.Items = []store.ContractPending{}, []store.ContractNumber{}
	if !read.PendingOver {
		for _, p := range read.Pending {
			one := alone
			one.Pending = []store.ContractPending{p}
			if passes(one) {
				kept.Pending = append(kept.Pending, p)
			} else {
				dropped = append(dropped, p.ID)
			}
		}
	}
	if !read.ItemsOver {
		for _, n := range read.Items {
			one := alone
			one.Items = []store.ContractNumber{n}
			if passes(one) {
				kept.Items = append(kept.Items, n)
			} else {
				dropped = append(dropped, n.ID)
			}
		}
	}
	if len(dropped) == 0 {
		return doc, nil, why, rule
	}
	// can_relink over every row measured, the ones left out included.
	if doc, err = numbersDocOver(kept, read.Items, mode, looks); err != nil {
		return kc.SettingsDoc{}, dropped, "encode", err
	}
	doc.Truncated = true
	why, rule = sectionRule(doc)
	return doc, dropped, why, rule
}

// encodeData is a document's data as the kit sends a body (its
// marshalPlain): no HTML escaping, so an & or a < in a name is one byte, not
// six, and no newline after it. A nil list is the caller's to make [].
func encodeData(v any) (json.RawMessage, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// pendingSent is a workspace's registrations as its last numbers section
// sent them: the pairing look compares what the process sees now with it.
type pendingSent map[uuid.UUID]pendingRow

// pendingRow is one registration's epoch as read, and its pairing and
// retry as sent.
type pendingRow struct {
	epoch             int
	pairing, canRetry bool
}
