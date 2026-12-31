package membership

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/numberacts"
	"whatserver2/internal/obs"
	"whatserver2/internal/relink"
	"whatserver2/internal/store"
)

// The settings part in the leader (step 12a; the platform's spec, section
// 14; docs/contract.md, "Settings and commands"): the numbers section's
// sender, the command feed's follower, the executor of the commands it
// takes, and the poster of their results. They run while the settings mode
// is read or on: the leader's watcher starts them when it reads either (at
// its start, every mode check and each notice) and stops them when it
// reads off. In read every command is answered kind_not_accepted, and the
// sections go with accepts [], so the console offers nothing.
//
// A reset is the account side's too: a signed gone on the command feed, or
// a page of another generation than the stored one, resets the account,
// token and command state in one transaction (Contract.RestartFromCommands),
// and cuts the account and token long-polls. It waits a minute after the
// last reset from this side or the token feed's, each of which resets the
// command state (resetGate); the account follower's own reset cuts the
// command long-poll (the follower's commands hook).

// The settings part's defaults.
const (
	// commandBackoffMin and commandBackoffMax bound the wait after a
	// command feed call that got no page: well under the 120 s after which
	// the console shows Wappie down.
	commandBackoffMin = 2 * time.Second
	commandBackoffMax = 20 * time.Second
	// resetFloor is the least time between two resets the command feed or
	// the token feed starts: each makes every document due and drops
	// results, so a fault must not repeat one in a loop (resetGate).
	resetFloor = time.Minute
	// noGeneration is the wait while the account side holds no generation
	// yet: it adopts the platform's from its first page.
	noGeneration = 2 * time.Second
	// sectionDebounce is how long after a change it shows a section is sent
	// (the spec's 14.2: "debounced to 2 s"), from the first change of a run.
	sectionDebounce = 2 * time.Second
	// connectionDebounce is the debounce of a connection that only flipped
	// between online and offline: a flapping number sends one section per
	// workspace at most this often.
	connectionDebounce = 30 * time.Second
	// sectionEvery is how long after an accepted section the next is due,
	// as the snapshots' hourly.
	sectionEvery = 55 * time.Minute
	// sectionBackoffMin and sectionBackoffMax bound the wait after a
	// section that was not accepted.
	sectionBackoffMin = 5 * time.Second
	sectionBackoffMax = time.Hour
	// pairingLook is how often the sender compares the pairings the
	// process runs with the pending rows it sent: a pairing starts and ends
	// with no row change.
	pairingLook = 10 * time.Second
	// resultsBackoffMin and resultsBackoffMax bound the wait after a
	// results post that got no answer.
	resultsBackoffMin = 2 * time.Second
	resultsBackoffMax = time.Minute
	// settingsIdle is the longest the executor and the results poster wait
	// without looking, should a kick be lost.
	settingsIdle = 30 * time.Second
	// trimEvery is how often the leader trims the ledger of rows past
	// their 30 days, beside the hourly maintenance's trim.
	trimEvery = 5 * time.Minute
	// cloudLook is how often the section sender looks at Wappie Cloud's
	// freshness (R7): when Cloud goes stale its installations sections
	// go at once with accepts [].
	cloudLook = 5 * time.Second
	// cloudWait is how long an installations section whose Cloud document
	// is below its seq (Cloud back after a stand-in) waits for Cloud's
	// next measurement before the sender looks again.
	cloudWait = 5 * time.Second
)

// SettingsConfig is the settings part's configuration in the leader: its
// timings (the defaults above when zero; tests shorten them) and what it
// asks of the process beside the database.
type SettingsConfig struct {
	// CommandWait is the command long-poll's wait in seconds (kc.MaxWait
	// when zero).
	CommandWait                          int
	CommandBackoffMin, CommandBackoffMax time.Duration
	ResetFloor                           time.Duration
	SectionDebounce, ConnectionDebounce  time.Duration
	SectionEvery                         time.Duration
	SectionBackoffMin, SectionBackoffMax time.Duration
	PairingLook                          time.Duration
	CloudLook, CloudWait                 time.Duration
	ResultsBackoffMin, ResultsBackoffMax time.Duration
	Idle, TrimEvery                      time.Duration
	// Numbers is the leader's process's registry: the pending rows'
	// pairing and retry. Nil: none pairs, none may be retried.
	Numbers NumberLooks
	// Identities is whatsmeow's map of LIDs and phone numbers, which
	// fills a half of a logged-out number's identity for its can_relink,
	// as the relink's Check fills it. Nil fills nothing.
	Identities relink.PhoneBook

	// Acts runs the numbers kinds (internal/numberacts), with the
	// process's registry and socket server. Nil: the leader's own, over its
	// database, with neither, which skips what they do.
	Acts *numberacts.Runner

	// Assistants is what the operator's configuration says of the
	// assistants (WS_MCP_* and WS_AI_*), which the integrations and mcp
	// sections show: static until a restart, whose leader start makes every
	// section due (the spec's 14.2: "it comes from configuration, so it
	// changes at a restart"). The zero value is a server with the connector
	// off.
	Assistants AssistantsConfig

	// stateRead, set by tests only, runs each time the command follower has
	// read the state, before it asks for a page, with its interrupt.
	stateRead func(interrupt func())
	// sections, set by tests only, are the sections the sender picks in
	// place of every one this binary renders: the tests of one section are
	// not disturbed by another's PUTs.
	sections []string
}

// AssistantsConfig is the operator's half of the assistants, as the
// integrations and mcp sections read it (config.MCP's fields and switches,
// copied so this package needs no configuration's).
type AssistantsConfig struct {
	// Enabled is the connector (WS_MCP_ENABLED); ContentEnabled,
	// MediaEnabled, SendEnabled, SendSelfEnabled and AIEnabled its kill
	// switches.
	Enabled, ContentEnabled, MediaEnabled, SendEnabled, SendSelfEnabled, AIEnabled bool
	// DenyTenants are the workspaces refused text, attachments, drafts and
	// AI whatever their own switches (WS_MCP_DENY_TENANTS).
	DenyTenants []uuid.UUID
	// WorkspaceDefault is what each workspace's own switches are until its
	// owner sets them (WS_MCP_WORKSPACE_DEFAULT on).
	WorkspaceDefault bool
	// EnclaveAllTenants and EnclaveTenants are the enclave reader's
	// workspaces: every one ("*"), or those listed. Neither with no enclave
	// reader configured.
	EnclaveAllTenants bool
	EnclaveTenants    []uuid.UUID
	// Hosted: the reader on this host is listed. UnknownAllowed: an untested
	// client may connect (WS_MCP_CIMD_MODE=any).
	Hosted, UnknownAllowed bool
	// AIOffFeatures and AIOffProviders are switched off everywhere, sorted.
	AIOffFeatures, AIOffProviders []string
	// NoticeMail: the new-assistant e-mail can go (a mail server and the
	// notice's public origin).
	NoticeMail bool
}

func (s SettingsConfig) commandWait() int {
	if s.CommandWait > 0 {
		return min(s.CommandWait, kc.MaxWait)
	}
	return kc.MaxWait
}

// picks are the sections the sender picks: every one this binary
// renders, but in a test that names its own.
func (s SettingsConfig) picks() []string {
	if s.sections != nil {
		return s.sections
	}
	return rendered
}

func (s SettingsConfig) sectionTimes() store.ContractSnapshotTimes {
	return store.ContractSnapshotTimes{
		Every:      or(s.SectionEvery, sectionEvery),
		BackoffMin: or(s.SectionBackoffMin, sectionBackoffMin),
		BackoffMax: or(s.SectionBackoffMax, sectionBackoffMax),
	}
}

// settingsWork is one leader's settings part: its four loops, while the
// settings mode is read or on, and the kicks between them.
type settingsWork struct {
	l   *Leader
	cfg SettingsConfig
	// accounts is the account follower: a reset here cuts its long-poll and
	// the token follower's, and kicks its round.
	accounts *follower
	// gate spaces this side's resets and the token feed's (resetGate).
	gate *resetGate
	// sections are the notices the section sender takes; executor and
	// results wake their loops.
	sections          *sectionNotices
	executor, results chan struct{}
	// current is the effective mode the loops run in ("" while off).
	current atomic.Pointer[string]
	// brake is the assistants switch the watcher last read (nil before its
	// first read, which is off).
	brake atomic.Pointer[string]

	mu sync.Mutex
	// cut ends the command long-poll in flight, or the pause after it;
	// cuts counts the interrupts, so one that came while no long-poll was
	// in flight is not lost.
	cut  context.CancelFunc
	cuts uint64
	// stop ends the running loops; nil while they do not run.
	stop context.CancelFunc
	wg   sync.WaitGroup
}

func newSettingsWork(l *Leader, accounts *follower, gate *resetGate) *settingsWork {
	cfg := l.Settings
	if cfg.Acts == nil {
		cfg.Acts = &numberacts.Runner{Store: l.Members.Contract, Log: l.log()}
		if l.Pool != nil {
			cfg.Acts.Devices = store.NewDevices(l.Pool)
		}
	}
	sw := &settingsWork{l: l, cfg: cfg, accounts: accounts, gate: gate, sections: newSectionNotices(),
		executor: make(chan struct{}, 1), results: make(chan struct{}, 1)}
	// A console relink's QRs go at the leader's pace, and its end wakes
	// this term's results poster and section sender. Set before any loop
	// starts; a relink captures them when it starts.
	if cfg.Acts.PutPairing == nil {
		m := l.Members
		cfg.Acts.PutPairing = func(ctx context.Context, id uuid.UUID, q kc.PairingQR) (bool, error) {
			if err := m.paced(ctx); err != nil {
				return false, err
			}
			return m.Client.PutPairing(ctx, id, q)
		}
	}
	cfg.Acts.Ended = func() {
		kick(sw.results)
		kick(sw.sections.wake)
	}
	return sw
}

// mode is the effective settings mode the loops run in, off while they do
// not.
func (sw *settingsWork) mode() string {
	if m := sw.current.Load(); m != nil {
		return *m
	}
	return store.SettingsOff
}

// assistants is the assistants switch the watcher last read: off before
// its first read. R0 and the integrations and mcp sections' accepts read
// it.
func (sw *settingsWork) assistants() string {
	if b := sw.brake.Load(); b != nil {
		return *b
	}
	return store.AssistantsOff
}

// setAssistants adopts the assistants switch the watcher read (a value
// this binary does not know reads as off), before set, so the loops it
// starts see it from their first send. When it changed while the loops run
// it makes the integrations and mcp sections due again, as set does for a
// switch of the mode: the switch's own transaction made them due, but a
// send measured before this watcher saw it may still go out with the old
// accepts. Only the leader's watcher calls it.
func (sw *settingsWork) setAssistants(ctx context.Context, v string) {
	if v != store.AssistantsOn {
		v = store.AssistantsOff
	}
	was := sw.brake.Swap(&v)
	if was == nil || *was == v {
		return
	}
	sw.mu.Lock()
	running := sw.stop != nil
	sw.mu.Unlock()
	if !running {
		// The loops' start makes every section due.
		return
	}
	if err := sw.l.Members.Contract.SectionsDueIn(ctx, store.AssistantsSections); err != nil {
		if ctx.Err() == nil {
			sw.l.log().Warn("contract: could not make the integrations and mcp sections due again after an assistants switch",
				"assistants", v, "error", err)
		}
		return
	}
	sw.l.log().Info("contract: assistants switched", "assistants", v)
}

// set starts the loops under ctx for mode read or on when they do not run,
// or stops them and waits for them for off. A switch between read and on
// keeps them running, and makes every document due again once the new mode
// is the one the sender reads: the switch's own transaction made them due,
// but a send measured before this watcher saw it may still go out with the
// old mode's accepts, and once accepted it would wait out the section
// cadence (55 minutes); one due again after that send's measurement goes
// again. Only the leader's watcher calls it, and the leader's end (halt).
func (sw *settingsWork) set(ctx context.Context, mode string) {
	sw.mu.Lock()
	running := sw.stop != nil
	was := sw.mode()
	if mode != store.SettingsOff {
		sw.current.Store(&mode)
	}
	switch {
	case mode != store.SettingsOff && running:
		sw.mu.Unlock()
		if was != mode {
			sw.dueAgain(ctx, mode)
		}
		return
	case mode == store.SettingsOff && !running:
		sw.mu.Unlock()
		return
	case mode == store.SettingsOff:
		stop := sw.stop
		sw.stop = nil
		sw.current.Store(nil)
		sw.mu.Unlock()
		stop()
		sw.wg.Wait()
		// A console relink's pairing never outlives the leader that
		// answers its command: its end is written now, and the next leader
		// answers whatever is left (the sweep).
		sw.cfg.Acts.Running.CancelAll()
		sw.l.log().Info("contract: settings stopped")
		return
	}
	// The store's own lines (a result rejected with a code the contract
	// does not name) go to the leader's log, as its own do.
	run, stop := context.WithCancel(obs.WithLogger(ctx, sw.l.log()))
	sw.stop = stop
	sw.mu.Unlock()
	sw.l.log().Info("contract: settings started", "mode", mode)
	sw.wg.Go(func() { sw.follow(run) })
	sw.wg.Go(func() { sw.execute(run) })
	sw.wg.Go(func() { sw.post(run) })
	sw.wg.Go(func() { (&sectionSender{sw: sw, pending: map[uuid.UUID]pendingSent{}}).run(run) })
}

// dueAgain makes every section and person document due now, after a switch
// to mode the sender now reads (set).
func (sw *settingsWork) dueAgain(ctx context.Context, mode string) {
	c := sw.l.Members.Contract
	err := c.SectionsDue(ctx)
	if err == nil {
		err = c.PersonsDue(ctx)
	}
	if err != nil && ctx.Err() == nil {
		// The switch's own transaction made them due; only a send
		// measured before this watcher saw it may wait for the cadence.
		sw.l.log().Warn("contract: could not make the documents due again after a settings switch", "mode", mode, "error", err)
		return
	}
	sw.l.log().Info("contract: settings switched", "mode", mode)
}

// halt stops the loops, if they run, and waits for them.
func (sw *settingsWork) halt() { sw.set(context.Background(), store.SettingsOff) }

// interrupt ends the command long-poll in flight, or its pause: another
// generation was seen, or the account side reset.
func (sw *settingsWork) interrupt() {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	sw.cuts++
	if sw.cut != nil {
		sw.cut()
	}
}

// notice takes a settings channel notice: a workspace whose numbers
// section changed, "c:" and one whose connection only flipped between
// online and offline, "u:" and a user whose notices changed (their person
// document), or "due"; Wappie Cloud's (R7): "r", a result it wrote, which
// the results poster posts at once rather than within its idle, and "i:"
// and a workspace, Cloud asked to measure again, which is Cloud's alone;
// and 0056's: "ai:" and "mcp:" and a workspace whose integrations or mcp
// section changed, "ai+:" and "mcp+:" one whose counters alone did. An
// older binary drops the new ones (none is a workspace's id).
func (sw *settingsWork) notice(payload string) {
	switch {
	case payload == cloudResult:
		kick(sw.results)
	case strings.HasPrefix(payload, store.CloudMeasurePrefix):
	default:
		sw.sections.notice(payload)
	}
}

// cloudResult is the settings channel's notice of a result Wappie Cloud
// wrote (store.CloudAct's).
const cloudResult = "r"

// The settings channel's tags of 0056's triggers, each before a
// workspace's id.
const (
	// integrationsTag and mcpTag: a change the section shows.
	integrationsTag = "ai:"
	mcpTag          = "mcp:"
	// integrationsCounterTag and mcpCounterTag: a change of the section's
	// counters alone (charged tokens; notices, sends and drafts), debounced
	// as a connection's flip is.
	integrationsCounterTag = "ai+:"
	mcpCounterTag          = "mcp+:"
)

// dirty takes a dirty channel notice (0051's: what a snapshot shows, the
// members included): the workspace's numbers and installations sections
// are due within the debounce too, and with "all" every section of every
// workspace (the spec's 14.2: after a document that changes the
// workspace's members).
func (sw *settingsWork) dirty(payload string) { sw.sections.dirty(payload) }

// The groups of sections a notice dirties (the plan's 5.1): what a
// number's change, a connection's flip and 0051's dirty notices show is
// the numbers and installations sections', never the integrations or mcp
// sections' (neither reads a number, a permission or a membership; an end
// a removal causes fires their own triggers).
const (
	groupNumbers      = "numbers"
	groupIntegrations = store.SectionIntegrations
	groupMCP          = store.SectionMCP
)

// noticeGroups are each group's sections, in key order, and noticeOrder
// the groups in the order take returns them.
var (
	noticeGroups = map[string][]string{
		groupNumbers:      {store.SectionInstallations, store.SectionNumbers},
		groupIntegrations: {store.SectionIntegrations},
		groupMCP:          {store.SectionMCP},
	}
	noticeOrder = []string{groupNumbers, groupIntegrations, groupMCP}
)

// noticeKey is one set of sectionNotices: a group, and whether its
// notices wait the connection debounce (a flip, a counter) rather than
// the section debounce.
type noticeKey struct {
	group string
	slow  bool
}

// sectionDirt is one statement applySectionNotices runs: the workspaces
// ids of a group, or with all every workspace's every section, due within
// the section debounce, or the connection debounce for slow.
type sectionDirt struct {
	group string
	ids   []uuid.UUID
	all   bool
	slow  bool
}

// sections are the sections d dirties: nil (every section) for all.
func (d sectionDirt) sections() []string {
	if d.all {
		return nil
	}
	return noticeGroups[d.group]
}

// sectionNotices is what the leader's watcher hands the section sender,
// never waiting on it: per source (the plan's 5.1), the workspaces whose
// numbers and installations sections a change touched, those whose
// connections only flipped, those whose integrations or mcp section, or
// their counters alone, changed, or every section of every workspace, and
// a wake when a section was made due sooner; and for the persons'
// documents, the users whose notices changed and the workspaces a change
// touched (a reader who lost Read no longer sees a pause notice there), or
// all of them (an account's status: "all"). 0056's tags never reach the
// persons': no person document shows an assistant.
type sectionNotices struct {
	mu               sync.Mutex
	sets             map[noticeKey]map[uuid.UUID]bool
	all              bool
	users, personsOf map[uuid.UUID]bool
	allPersons       bool
	wake             chan struct{}
}

func newSectionNotices() *sectionNotices {
	return &sectionNotices{sets: map[noticeKey]map[uuid.UUID]bool{}, users: map[uuid.UUID]bool{},
		personsOf: map[uuid.UUID]bool{}, wake: make(chan struct{}, 1)}
}

// mark adds id to the set of key; under mu.
func (n *sectionNotices) mark(key noticeKey, id uuid.UUID) {
	set := n.sets[key]
	if set == nil {
		set = map[uuid.UUID]bool{}
		n.sets[key] = set
	}
	set[id] = true
}

// noticeTags are the settings channel's tags this package takes before a
// workspace's id, and the set each fills.
var noticeTags = []struct {
	tag string
	key noticeKey
}{
	{"c:", noticeKey{groupNumbers, true}},
	{integrationsTag, noticeKey{groupIntegrations, false}},
	{mcpTag, noticeKey{groupMCP, false}},
	{integrationsCounterTag, noticeKey{groupIntegrations, true}},
	{mcpCounterTag, noticeKey{groupMCP, true}},
}

// notice takes a settings channel payload.
func (n *sectionNotices) notice(payload string) {
	if payload == "due" {
		kick(n.wake)
		return
	}
	if rest, ok := strings.CutPrefix(payload, "u:"); ok {
		if id, err := uuid.Parse(rest); err == nil {
			n.mu.Lock()
			n.users[id] = true
			n.mu.Unlock()
			kick(n.wake)
		}
		return
	}
	for _, t := range noticeTags {
		if rest, ok := strings.CutPrefix(payload, t.tag); ok {
			if id, err := uuid.Parse(rest); err == nil {
				n.mu.Lock()
				n.mark(t.key, id)
				n.mu.Unlock()
				kick(n.wake)
			}
			return
		}
	}
	n.dirty(payload)
}

// dirty takes a workspace's id (its numbers and installations sections,
// and its persons' documents), or "all" (every section and every person);
// any other payload is dropped.
func (n *sectionNotices) dirty(payload string) {
	n.mu.Lock()
	if payload == "all" {
		n.all, n.allPersons = true, true
	} else if id, err := uuid.Parse(payload); err == nil {
		n.mark(noticeKey{groupNumbers, false}, id)
		n.personsOf[id] = true
	} else {
		n.mu.Unlock()
		return
	}
	n.mu.Unlock()
	kick(n.wake)
}

// take returns and forgets what the notices said, one sectionDirt per
// statement: every section of every workspace first, then each group's
// workspaces, a slow set's without those its fast set holds (they are due
// sooner already).
func (n *sectionNotices) take() []sectionDirt {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []sectionDirt
	if n.all {
		out = append(out, sectionDirt{all: true})
	}
	for _, group := range noticeOrder {
		fast, slow := n.sets[noticeKey{group, false}], n.sets[noticeKey{group, true}]
		var ids, flips []uuid.UUID
		for id := range fast {
			ids = append(ids, id)
		}
		for id := range slow {
			if !fast[id] {
				flips = append(flips, id)
			}
		}
		if len(ids) > 0 {
			out = append(out, sectionDirt{group: group, ids: ids})
		}
		if len(flips) > 0 {
			out = append(out, sectionDirt{group: group, ids: flips, slow: true})
		}
	}
	n.sets, n.all = map[noticeKey]map[uuid.UUID]bool{}, false
	return out
}

// takePersons returns and forgets the users whose notices changed and the
// workspaces whose persons' documents a change may have changed, or all.
func (n *sectionNotices) takePersons() (users, workspaces []uuid.UUID, all bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for id := range n.users {
		users = append(users, id)
	}
	for id := range n.personsOf {
		workspaces = append(workspaces, id)
	}
	all = n.allPersons
	n.users, n.personsOf, n.allPersons = map[uuid.UUID]bool{}, map[uuid.UUID]bool{}, false
	return users, workspaces, all
}

// givePersons puts back what takePersons returned, when it could not be
// written.
func (n *sectionNotices) givePersons(users, workspaces []uuid.UUID, all bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.allPersons = n.allPersons || all
	for _, id := range users {
		n.users[id] = true
	}
	for _, id := range workspaces {
		n.personsOf[id] = true
	}
}

// give puts back what take returned and was not written.
func (n *sectionNotices) give(dirts []sectionDirt) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, d := range dirts {
		if d.all {
			n.all = true
			continue
		}
		for _, id := range d.ids {
			n.mark(noticeKey{d.group, d.slow}, id)
		}
	}
}

// pause waits d, or less when ctx ends or wake is kicked; false when ctx
// ended.
func pause(ctx context.Context, d time.Duration, wake <-chan struct{}) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-wake:
	case <-t.C:
	}
	return true
}
