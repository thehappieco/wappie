package store

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/ledger"
)

// The replay's rule over generated histories of one number: what people and
// operators did to it, copies of the database at any moment, and up to three
// restores of them. The generator keeps the truth, the number as it was right
// before the restore, beside the ledger's lines, and models the store's acts
// as their own code does them; TestReplayRuleOnTheStore holds the model of the
// replay to the real one.

// NumberForTest is the number in one database, or in a copy of it.
type NumberForTest struct {
	// Gone is purged whole.
	Gone bool
	// Team is where it is: in the team, or in its person's own workspace.
	Team bool
	// DeletedAt is zero for a live number, and ByPerson is false for a
	// closing's deletion, or a replay's own (Unledgered: no line has it).
	DeletedAt, PurgeAfter time.Time
	ByPerson, Unledgered  bool
	Started               bool
	// Closing is an open closing of the person's account in this database.
	Closing, Approved bool
	// purges are the purged events this database has, by deletion.
	purges map[time.Time]time.Time
}

func (n NumberForTest) copied() NumberForTest {
	purges := map[time.Time]time.Time{}
	for at, when := range n.purges {
		purges[at] = when
	}
	n.purges = purges
	return n
}

// Live is neither deleted nor gone.
func (n NumberForTest) Live() bool { return !n.Gone && n.DeletedAt.IsZero() }

// Held is at the hold date.
func (n NumberForTest) Held() bool { return n.excluded() && n.PurgeAfter.Equal(ClosingHoldDate) }

func (n NumberForTest) excluded() bool { return !n.Gone && !n.DeletedAt.IsZero() }

// gated is that a closing not approved stops its purge.
func (n NumberForTest) gated() bool { return n.Closing && !n.Approved && !n.Team }

// Due is that its date is over.
func (n NumberForTest) Due(now time.Time) bool { return n.excluded() && !n.PurgeAfter.After(now) }

// whole is live, or deleted and still to be recovered, now or once a closing
// ends.
func (n NumberForTest) whole(now time.Time) bool {
	return !n.Gone && !n.Started && (n.Live() || n.until(now).After(now))
}

// until is the date its person can recover it to: with a closing open nobody
// can, and its end gives the days of giveBackTx, whatever date an approval gave.
func (n NumberForTest) until(now time.Time) time.Time {
	if n.Closing && n.ByPerson {
		return closingEndGives(n.DeletedAt, now)
	}
	return n.PurgeAfter
}

// closingEndGives is giveBackTx's date for a number its person had deleted.
func closingEndGives(deletedAt, now time.Time) time.Time {
	if at := deletedAt.Add(deletionWindow); at.After(now.Add(7 * historyDay)) {
		return at
	}
	return now.Add(7 * historyDay)
}

func (n NumberForTest) workspace() uuid.UUID {
	if n.Team {
		return HistoryTeamForTest
	}
	return HistoryHomeForTest
}

// RestoreForTest is one restore of a history: the copy put back at Now, the
// lines of the ledger then, and the number in truth right before.
type RestoreForTest struct {
	Device             uuid.UUID
	Copy, Truth, After NumberForTest
	Lines              []ledger.Line
	Now                time.Time
	// Leave is -leave-excluded for it, and NeedsLeave that the replay
	// refuses without.
	Leave, NeedsLeave bool
	// Lost is that the host was lost, and the ledger is an off-host copy, no
	// older than the newest snapshot: it may lack the last lines.
	Lost                bool
	Action              string
	ledgerSays, history string
}

// The two workspaces and the person of every history.
var (
	HistoryTeamForTest   = uuid.MustParse("00000000-0000-4000-8000-000000000001")
	HistoryHomeForTest   = uuid.MustParse("00000000-0000-4000-8000-000000000002")
	HistoryPersonForTest = uuid.MustParse("00000000-0000-4000-8000-000000000003")
)

type numberHistory struct {
	r      *rand.Rand
	device uuid.UUID
	now    time.Time
	stamps map[time.Time]bool
	db     NumberForTest
	copies []struct {
		db NumberForTest
		at time.Time
		// lines is how many the ledger had, whose copy goes with it.
		lines int
	}
	lines    []ledger.Line
	acts     []string
	restores []RestoreForTest
}

func (h *numberHistory) id() uuid.UUID {
	var id uuid.UUID
	for i := range id {
		id[i] = byte(h.r.IntN(256))
	}
	id[6], id[8] = id[6]&0x0f|0x40, id[8]&0x3f|0x80
	return id
}

const historyDay = 24 * time.Hour

// clock goes on by minutes, days or weeks, and now and then steps back. No
// two acts have one time: the database's has microseconds.
func (h *numberHistory) clock() {
	switch n := h.r.IntN(10); {
	case n == 0:
		h.now = h.now.Add(-time.Duration(1+h.r.IntN(3600)) * time.Second)
	case n < 5:
		h.now = h.now.Add(time.Duration(1+h.r.IntN(7200)) * time.Second)
	case n < 8:
		h.now = h.now.Add(time.Duration(1+h.r.IntN(10)) * historyDay)
	default:
		h.now = h.now.Add(time.Duration(25+h.r.IntN(20)) * historyDay)
	}
	for h.now = h.now.Add(time.Microsecond); h.stamps[h.now]; h.now = h.now.Add(time.Microsecond) {
	}
	h.stamps[h.now] = true
}

func (h *numberHistory) line(kind string) {
	l := ledger.Line{V: ledger.Version, EventID: h.id(), Type: kind, WorkspaceID: h.db.workspace(), DeviceID: h.device, OccurredAt: h.now}
	at, until := h.db.DeletedAt, h.db.PurgeAfter
	switch kind {
	case ledger.TypeDeleted:
		until = at.Add(deletionWindow)
		if h.db.ByPerson {
			l.DeletedBy = &HistoryPersonForTest
		}
		l.DeletedAt, l.PurgeAfter = &at, &until
	case ledger.TypePurged:
		l.DeletedAt, l.PurgeAfter = &at, &until
	case ledger.TypeRecovered:
		l.DeletedAt = &at
	case ledger.TypeMovedOut:
		l.ToWorkspaceID = &HistoryHomeForTest
	}
	h.lines = append(h.lines, l)
}

func (h *numberHistory) delete(byPerson bool) {
	h.db.DeletedAt, h.db.PurgeAfter, h.db.ByPerson, h.db.Unledgered = h.now, h.now.Add(deletionWindow), byPerson, false
	if !byPerson {
		h.db.PurgeAfter = ClosingHoldDate
	}
	h.line(ledger.TypeDeleted)
}

func (h *numberHistory) recover() {
	h.line(ledger.TypeRecovered)
	h.db.DeletedAt, h.db.PurgeAfter, h.db.ByPerson, h.db.Unledgered = time.Time{}, time.Time{}, false, false
}

// purge is a purge's end: the database writes its line once.
func (h *numberHistory) purge() {
	if at, ok := h.db.purges[h.db.DeletedAt]; !ok || h.now.Sub(at) > deletionWindow && !h.db.Closing {
		h.line(ledger.TypePurged)
		h.db.purges[h.db.DeletedAt] = h.now
	}
	h.db.Gone, h.db.Started = true, false
}

type historyAct struct {
	name   string
	weight int
	can    bool
	do     func()
}

func (h *numberHistory) sooner(at time.Time) {
	if at.Before(h.db.PurgeAfter) {
		h.db.PurgeAfter = at
	}
}

// acts are what can happen to the number now.
func (h *numberHistory) possible() []historyAct {
	n := &h.db
	return []historyAct{
		{"copy", 3, true, func() {
			if n.Gone && len(h.copies) > 0 && h.copies[len(h.copies)-1].db.Gone {
				return
			}
			h.copies = append(h.copies, struct {
				db    NumberForTest
				at    time.Time
				lines int
			}{n.copied(), h.now, len(h.lines)})
		}},
		{"delete", 4, n.Live() && !n.Closing, func() { h.delete(true) }},
		{"recover", 4, n.excluded() && !n.Started && !n.Due(h.now) && !n.Closing, h.recover},
		{"move", 4, n.Live() && n.Team, func() { h.line(ledger.TypeMovedOut); n.Team = false }},
		{"closing", 3, !n.Gone && !n.Team && !n.Closing, func() {
			n.Closing = true
			switch {
			case n.Live():
				h.delete(false)
			case !n.ByPerson && !n.Started:
				n.PurgeAfter = ClosingHoldDate
			}
		}},
		{"approve", 3, n.excluded() && n.gated(), func() {
			// purgeOnTx: the closing's date, up to 28 days on, also for one
			// whose own passed while the closing waited.
			n.Approved = true
			due := h.now.Add(time.Duration(h.r.IntN(2)*h.r.IntN(29)) * historyDay)
			if n.Due(h.now) {
				n.PurgeAfter = due
			}
			h.sooner(due)
		}},
		{"cancel", 4, n.excluded() && n.Closing, func() {
			n.Closing, n.Approved = false, false
			switch {
			case n.Started:
				n.PurgeAfter = ClosingHoldDate
			case !n.ByPerson:
				h.recover()
			default:
				n.PurgeAfter = closingEndGives(n.DeletedAt, h.now)
			}
		}},
		{"cancel held", 2, n.Held() && !n.Closing && !n.Team && !n.ByPerson && !n.Started, h.recover},
		{"purge now", 2, n.excluded() && !n.Closing, func() { h.sooner(h.now) }},
		{"operator's -now", 1, n.excluded() && !n.gated(), func() { h.sooner(h.now); h.purge() }},
		{"purge begins", 2, n.Due(h.now) && !n.gated(), func() { n.Started = true }},
		{"purge", 4, n.Due(h.now) && !n.gated(), h.purge},
	}
}

// restore puts a copy back and replays the ledger over it, its lines doubled
// and in any order, and goes on from there.
func (h *numberHistory) restore() bool {
	var young []int
	for i, c := range h.copies {
		// One the copy has no more ends the history: half as often.
		if h.now.Sub(c.at) < 90*historyDay && (!c.db.Gone || h.r.IntN(2) == 0) {
			young = append(young, i)
		}
	}
	if len(young) == 0 || len(h.lines) == 0 {
		return false
	}
	c := h.copies[young[h.r.IntN(len(young))]]
	lost := h.r.IntN(4) == 0
	if lost {
		least := max(1, h.copies[len(h.copies)-1].lines)
		h.lines = h.lines[:least+h.r.IntN(len(h.lines)-least+1)]
	}
	out := RestoreForTest{Device: h.device, Copy: c.db.copied(), Truth: h.db.copied(), Now: h.now, Lines: slices.Clone(h.lines), Leave: h.r.IntN(2) == 0, Lost: lost}
	for range h.r.IntN(3) {
		out.Lines = append(out.Lines, h.lines[h.r.IntN(len(h.lines))])
	}
	h.r.Shuffle(len(out.Lines), func(i, j int) { out.Lines[i], out.Lines[j] = out.Lines[j], out.Lines[i] })
	h.acts = append(h.acts, fmt.Sprintf("restore the copy of %s", c.at.Format(time.RFC3339)))
	out.history = strings.Join(h.acts, "\n  ")

	devices, problems := ledger.Fold(out.Lines)
	if len(devices) != 1 || len(problems) != 0 {
		out.Action = fmt.Sprintf("the fold: %v", problems)
		h.restores = append(h.restores, out)
		return false
	}
	d := devices[0]
	out.ledgerSays = d.State
	if out.Copy.Gone {
		out.Action = replayMissing
		out.NeedsLeave = refuseMissing(d, false) != ""
		if refusal := refuseMissing(d, true); refusal != "" {
			out.Action = "refused: " + refusal
		}
		h.db, out.After = out.Copy.copied(), out.Copy.copied()
		h.restores = append(h.restores, out)
		return false
	}
	row := replayRow{tenant: out.Copy.workspace(), now: h.now, purgeStarted: out.Copy.Started}
	if !out.Copy.Live() {
		row.deletedAt, row.purgeAfter = &out.Copy.DeletedAt, &out.Copy.PurgeAfter
	}
	team := d.Workspace == HistoryTeamForTest
	step, refusal := decideReplay(d, row, false, team)
	if out.NeedsLeave = refusal != ""; out.NeedsLeave || out.Leave {
		out.Leave = true
		step, refusal = decideReplay(d, row, true, team)
	}
	if refusal != "" {
		out.Action = "refused: " + refusal
		h.restores = append(h.restores, out)
		return false
	}
	out.Action = step.action
	h.db = out.Copy.copied()
	h.db.Approved = false
	h.replayed(step)
	out.After = h.db.copied()
	h.restores = append(h.restores, out)
	return true
}

// replayMissing is the Action of a restore of a copy that has the number no
// more.
const replayMissing = "missing"

// replayed is replayStepTx, on the model's number.
func (h *numberHistory) replayed(step replayStep) {
	n, d := &h.db, step.device
	switch step.action {
	case "", ReplayStaysExcluded, ReplayKept:
		return
	case ReplayRecovered:
		n.DeletedAt, n.PurgeAfter, n.ByPerson, n.Unledgered = time.Time{}, time.Time{}, false, false
		return
	}
	at, until := d.DeletedAt, step.until
	switch {
	case d.State == ledger.StatePurged:
		until = d.PurgeAfter
	case step.fresh:
		at, until = h.now, h.now.Add(deletionWindow)
		if n.Started {
			until = ClosingHoldDate
		}
	}
	if d.State == ledger.StateExcluded {
		n.PurgeAfter = until
	}
	if !n.DeletedAt.Equal(at) {
		n.DeletedAt, n.PurgeAfter, n.ByPerson, n.Unledgered = at, until, d.DeletedBy != nil, step.fresh
	}
	if d.State == ledger.StatePurged {
		h.sooner(d.PurgeAfter)
		h.sooner(h.now)
		n.purges[at] = h.now
	}
}

func (h *numberHistory) act(a historyAct) {
	h.acts = append(h.acts, h.now.Format(time.RFC3339)+" "+a.name)
	a.do()
}

// historyLeads are acts before each restore, which a third of the histories do
// in this order among the others: ways into what chance alone comes to once in
// ten thousand.
var historyLeads = [][3][]string{
	{{"closing", "approve", "purge begins", "copy", "purge"}, {"closing", "cancel"}},
	{{"delete", "copy", "purge now", "purge begins", "purge"}, {"closing", "cancel", "recover"}},
	{{"copy", "delete", "copy", "recover", "move"}, {"operator's -now"}},
	{{"copy", "move", "closing"}, {"recover", "delete"}},
	{{"delete", "copy", "closing", "approve", "copy", "cancel"}, {"closing", "approve", "copy", "cancel"}},
	{{"delete", "copy", "purge now", "purge begins", "copy"}, {"recover", "delete"}},
	{{"delete", "copy", "purge now", "purge begins", "copy", "recover"}, {"purge now", "purge begins", "copy"}, {"copy"}},
	{{"copy", "move", "copy"}, {"copy"}, {"copy"}},
	{{"copy", "closing", "approve", "purge begins", "purge", "copy"}, {"closing", "cancel"}},
	{{"delete", "closing", "copy", "approve", "cancel"}, {"closing", "copy", "approve", "cancel"}},
	{{"delete", "copy", "recover"}, {"copy", "delete", "copy", "recover"}, {"copy", "delete", "copy", "recover"}},
}

// ReplayHistoryForTest is the restores of one generated history, up to three.
func ReplayHistoryForTest(seed uint64) []RestoreForTest {
	h := &numberHistory{r: rand.New(rand.NewPCG(seed, 131)), stamps: map[time.Time]bool{}, //nolint:gosec // a fixed seed is the point
		now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), db: NumberForTest{Team: true, purges: map[time.Time]time.Time{}}}
	h.device = h.id()
	var leads [3][]string
	if h.r.IntN(3) == 0 {
		leads = historyLeads[h.r.IntN(len(historyLeads))]
	}
	h.db.Team = h.r.IntN(4) > 0
	for leg := range 1 + h.r.IntN(3) {
		for range 3 + h.r.IntN(12) {
			h.clock()
			if lead := &leads[leg]; len(*lead) > 0 && h.r.IntN(3) > 0 {
				if i := slices.IndexFunc(h.possible(), func(a historyAct) bool { return a.can && a.name == (*lead)[0] }); i >= 0 {
					*lead = (*lead)[1:]
					h.act(h.possible()[i])
					continue
				}
			}
			var can []historyAct
			total := 0
			for _, a := range h.possible() {
				if a.can {
					can, total = append(can, a), total+a.weight
				}
			}
			at := h.r.IntN(total)
			for _, a := range can {
				if at -= a.weight; at < 0 {
					h.act(a)
					break
				}
			}
		}
		h.clock()
		if !h.restore() {
			break
		}
	}
	return h.restores
}

// Broken says which part of the replay's rule a restore breaks, or nothing.
// after is the number then, reported whether the replay's report names it, and
// half whether it says that a purge of it had started.
func (r RestoreForTest) Broken(after NumberForTest, reported, half bool) string {
	switch {
	case r.ledgerSays == "" || strings.HasPrefix(r.Action, "refused"):
		return "the replay cannot finish"
	case r.Copy.Gone && !r.NeedsLeave && r.Truth.whole(r.Now) && !r.GivenUp():
		return "a number is not in the copy, an older one may have it, and nobody was told"
	case r.Copy.Gone:
		return ""
	case r.Lost && r.GivenUp():
		// Its recovery, after the purge, is in no line left: nothing tells it
		// from a number purged for good.
	case r.Truth.Live() && after.Gone:
		return "a live number was purged"
	case r.Truth.Live() && after.Due(r.Now):
		return "a live number is due"
	case r.Lost && r.Truth.whole(r.Now) && after.excluded() && !after.gated() && after.PurgeAfter.Before(r.Now.Add(closingEndWindow)):
		return "a number whose last lines were lost has less than 7 days"
	case r.Lost:
		// What only the lost lines had, a deletion or a move, is lost.
	case r.Truth.Live() && !after.Live() && !r.NeedsLeave:
		return "a live number is deleted, and nobody asked for it"
	case r.Truth.Live() && !after.Live() && !after.DeletedAt.Equal(r.Copy.DeletedAt) && after.PurgeAfter.Before(r.Now.Add(deletionWindow)):
		return "a live number left excluded has less than its 30 days"
	case r.Truth.Live() && !after.Live() && after.PurgeAfter.Before(r.Now.Add(closingEndWindow)):
		return "a live number that stays excluded has less than 7 days"
	case r.Truth.Gone && after.Live():
		return "a purged number is back"
	case r.Truth.excluded() && !r.Truth.Unledgered && after.Live():
		return "a deleted number is back"
	case r.Truth.Held() && !r.Truth.ByPerson && !r.Truth.Unledgered && r.ledgerSays == ledger.StateExcluded && after.Due(r.Now) && !after.gated():
		return "a closing's number held back is due, and nobody approved it"
	// One the ledger has as purged was given up once: that a restore brought
	// it back, and a closing's end then gave it days, does not undo that. The
	// day is for the clock's steps back.
	case r.Truth.excluded() && r.Truth.whole(r.Now) && !r.GivenUp() && after.PurgeAfter.Before(r.Truth.until(r.Now).Add(-historyDay)) && !after.gated():
		return "a deleted number that can be recovered is purged sooner than in truth"
	case r.Truth.whole(r.Now) && after.Started && !r.NeedsLeave && !after.DeletedAt.Equal(r.Copy.DeletedAt):
		return "a whole number is left half purged under a new deletion, and nobody asked for it"
	}
	switch {
	case after.Started && !half:
		return "a number is half purged, and the report does not say so"
	case after.excluded() && !reported:
		return "a deleted number is not in the report"
	}
	return ""
}

// GivenUp is that the ledger has it as purged, and nothing in it says that it
// came back since: of a live number only where the last lines are lost.
func (r RestoreForTest) GivenUp() bool {
	return r.ledgerSays == ledger.StatePurged && (r.Lost || !r.Truth.Live())
}

// LedgerLive is that the ledger has it as live.
func (r RestoreForTest) LedgerLive() bool { return r.ledgerSays == ledger.StateLive }

// Kind is what the replay had before it, in a few words: the store's test
// takes some histories of each.
func (r RestoreForTest) Kind() string {
	return fmt.Sprintf("the ledger %s, lost %v, the copy gone %v, live %v, half purged %v, held %v, due %v, refused %v",
		r.ledgerSays, r.Lost, r.Copy.Gone, r.Copy.Live(), r.Copy.Started, r.Copy.Held(), r.Copy.Due(r.Now), r.NeedsLeave)
}

func (r RestoreForTest) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "at %s, the ledger says %q, left excluded %v: %s\n  %s\ntruth %+v\ncopy  %+v\nafter %+v\n",
		r.Now.Format(time.RFC3339), r.ledgerSays, r.Leave, r.Action, r.history, r.Truth, r.Copy, r.After)
	for _, l := range r.Lines {
		fmt.Fprintf(&b, "  %-10s %s in %s of %s\n", l.Type, l.OccurredAt.Format(time.RFC3339Nano), l.WorkspaceID.String()[35:], l.DeletedAt)
	}
	return b.String()
}

// Whatever happened to a number, and whichever copy is put back, once or
// twice: one live in truth is never purged nor due without a new act of a
// person or an operator, one that could be recovered is never purged sooner
// than it would have been, one purged never comes back readable, unless a
// closing's end gave it back, and every one left deleted is in the report.
func TestReplayRule(t *testing.T) {
	broken, first := map[string]int{}, map[string]string{}
	actions, seconds, thirds := map[string]int{}, 0, 0
	// The cases too rare for the actions above to show that they came.
	undone, unrecovered, moved := 0, 0, 0
	for seed := range uint64(60000) {
		restores := ReplayHistoryForTest(seed)
		if len(restores) > 1 {
			seconds++
		}
		if len(restores) > 2 {
			thirds++
		}
		for _, r := range restores {
			actions[r.Action]++
			switch {
			case r.Copy.Gone && r.NeedsLeave && r.Truth.Live():
				undone++
			case r.Lost && r.Truth.Live() && r.Copy.Due(r.Now) && r.ledgerSays == ledger.StateExcluded && r.Copy.Team:
				unrecovered++
			case r.Truth.Closing && r.Truth.ByPerson && r.Truth.PurgeAfter.After(r.Truth.until(r.Now)):
				moved++
			}
			if what := r.Broken(r.After, r.Action != "", r.Action != ""); what != "" {
				if broken[what]++; first[what] == "" {
					first[what] = fmt.Sprintf("seed %d, %s", seed, r)
				}
			}
		}
	}
	for what, n := range broken {
		t.Errorf("%d times: %s\nfirst %s", n, what, first[what])
	}
	for _, a := range []string{"", ReplayExcluded, ReplayPurgeDue, ReplayRecovered, ReplayLeftExcluded, ReplayStaysExcluded} {
		if actions[a] < 500 {
			t.Errorf("only %d restores came to %q: %v", actions[a], a, actions)
		}
	}
	if seconds < 10000 || thirds < 5000 {
		t.Errorf("only %d histories have a second restore, and %d a third", seconds, thirds)
	}
	if undone < 15 || unrecovered < 15 || moved < 100 {
		t.Errorf("only %d live numbers purged from the copy, %d in a team with the recovery lost, and %d overdue ones on a closing's later date", undone, unrecovered, moved)
	}
	t.Logf("%v, %d with a second restore, %d with a third", actions, seconds, thirds)
}
