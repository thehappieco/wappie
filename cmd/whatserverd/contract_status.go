package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"whatserver2/internal/config"
	"whatserver2/internal/membership"
	"whatserver2/internal/store"
)

// whatserverd contract status, diff and mode (the plan's 4.4, 4.8 and
// 4.13): the operator's view of the contract, as the service user runs it
// (systemd-run with runtime.env as its environment and the release as its
// working directory). None of them calls the platform: status reads the
// database, what the server published of its secrets and the sealed
// files; diff recomputes observe's differences; mode writes the mode, and to
// enforce only by the digest of the dry run that was read (DS62).

// The early warnings of contract status --check (the plan's 18): each well
// before the platform's own alert, which mails the operator after 10
// minutes without a read of the feed (contract_feed_silent) and after 90
// minutes without a workspace's snapshot (contract_snapshots_stale).
const (
	// checkFeedRead: the leader's last feed page, while the contract is on.
	checkFeedRead = 5 * time.Minute
	// checkSnapshot: an open platform workspace named this long ago with
	// no snapshot accepted since, or its last one this old.
	checkSnapshot = 60 * time.Minute
	// checkPublished: the last trusted published_through, while on; past
	// it every sub's freshness rests on its own answers (README 7.1).
	checkPublished = time.Hour
	// checkErrors: how far back a contract ERROR the leader recorded is
	// reported.
	checkErrors = 24 * time.Hour
	// checkRound: how long the round's passes may leave held subs with no
	// document, their PUTs failing, while on (the leader's ERROR's bound).
	checkRound = 15 * time.Minute
	// checkParked: how long after the switch to the mode a park from
	// before it is told. The leader's start releases every park for one
	// try, within its retry (5 s) of the switch, twice it after a lost
	// lock; a park since the switch is told at once.
	checkParked = 2 * time.Minute
	// checkEvents: how long a workspace's queue of events may go without
	// a verdict on its batches, while on: an hour is the backoff's cap, so
	// a queue failing this long has been tried at least a dozen times. Its
	// events may stay pending as long, whatever the cause (a sender whose
	// own store calls fail records no failure on the queue).
	checkEvents = 60 * time.Minute
	// checkApply: how long a stored document may wait to be applied, or a
	// part of one, or a team's closing, at enforce, and how long after a
	// document was stored an older answer is still one that crossed it.
	checkApply = 10 * time.Minute
)

// defaultSealedSecret is where the installer seals the current secret
// (contract-secret.sh install): the never-observed finding looks there when
// runtime.env names no file, since a restored runtime.env may lack the
// contract's settings.
var defaultSealedSecret = "/opt/wappie/sealed/" + membership.SecretFileName

// contractStatusCommand is contract status [--check].
func contractStatusCommand(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("contract status", flag.ContinueOnError)
	check := fs.Bool("check", false, "exit 1 with one line per finding (prune-backups' daily list)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{arg: "contract status " + strings.Join(fs.Args(), " ")}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	a, closeAll, err := setupCurrent(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	return contractStatus(ctx, store.NewContract(a.pools.API), a.cfg.Contract, newClosingTools(a.cfg), *check, out)
}

// contractStatus prints the contract's state and, with check, its findings,
// and then returns exit status 1 when there is any.
func contractStatus(ctx context.Context, c *store.Contract, cfg config.Contract, t closingTools, check bool, out io.Writer) error {
	st, err := c.Status(ctx)
	if err != nil {
		return err
	}
	ts, err := c.Tokens().TokenStatus(ctx, st.Now.Add(-checkErrors))
	if err != nil {
		return err
	}
	// The settings part's state is a finding when it cannot be read, never
	// the end of the daily job's look at the rest; the entitlements part's
	// too.
	sst, serr := c.SettingsStatus(ctx)
	est, eerr := c.EntStatus(ctx)
	tst, terr := c.TrialKeyState(ctx)
	cst, clerr := c.CloudStatus(ctx)
	checks, cerr := c.LinkChecks(ctx)
	loaded, published, lerr := readLoaded(cfg.LoadedFile)
	return statusReport(out, st, ts, statusParts{
		settings: sst, settingsErr: serr,
		entitlements: est, entitlementsErr: eerr,
		trial: tst, checks: checks, trialErr: errors.Join(terr, cerr),
		cloud: cst, cloudErr: clerr,
		members: readMembers(ctx, c), closings: t.readClosings(ctx, c, st.Now),
	}, cfg, loaded, published, lerr, sealedFiles(cfg), check)
}

// statusParts is what contract status read of the parts beside the
// contract's own state and the token part's, each with why it could not:
// a finding, never the end of the look at the rest.
type statusParts struct {
	settings        store.ContractSettingsStatus
	settingsErr     error
	entitlements    store.ContractEntStatus
	entitlementsErr error
	trial           store.TrialKeyState
	checks          store.LinkCheckCounts
	trialErr        error // the trial key's, or the link checks'
	cloud           store.ContractCloudStatus
	cloudErr        error
	members         membersStatus
	closings        closingsStatus
}

// statusReport is contract status's output from what it read: the lines the
// kits read by their prefixes (mode:, transport:, feed:, generation:,
// published_through:, subs:, the workspaces' and finding:), as they were
// before the token part (settings: after mode: only when the settings part's
// state could not be read), then the token part's, each starting with
// "tokens ", then, with check, the findings of every part, with exit status
// 1 when there is any.
func statusReport(out io.Writer, st store.ContractStatus, ts store.TokenStatus, p statusParts, cfg config.Contract,
	loaded membership.Loaded, published bool, lerr error, files sealed, check bool) error {
	w := &lines{w: out}
	s := st.State
	w.f("mode: %s (since %s)", s.Mode, stamp(s.ModeChangedAt))
	if p.settingsErr != nil {
		w.f("settings: unreadable: %v", p.settingsErr)
	}
	w.f("transport: %s", cfg.Transport())
	switch {
	case lerr != nil:
		w.f("secrets (server): unreadable: %v", lerr)
	case !published:
		w.f("secrets (server): nothing published")
	default:
		w.f("secrets (server): pid=%d loaded_at=%s reloads=%d current=%s other=%s error=%s",
			loaded.PID, stamp(loaded.LoadedAt), loaded.Reloads, loaded.Current, loaded.Other, loaded.Error)
	}
	w.f("secrets (files): state=%s current=%s other=%s", files.state, files.current, files.other)
	if s.Generation != nil {
		w.f("generation: %s confirmed=%t", s.Generation, s.GenerationConfirmed)
	} else {
		w.f("generation: none")
	}
	w.f("cursor: %d", s.FeedCursor)
	w.f("published_through: %s", ago(st.Now, s.PublishedThrough))
	w.f("feed: last page %s", ago(st.Now, s.FeedReadAt))
	if s.FeedError != "" {
		w.f("feed: failing since %s (%s)", ago(st.Now, s.FeedErrorAt), s.FeedError)
	}
	round := "pending"
	if s.RoundGeneration != nil && s.Generation != nil && *s.RoundGeneration == *s.Generation {
		round = "done"
	}
	w.f("subs: held %d, followed %d, subscriptions %d, round %s", st.Held, st.Followed, st.Accounts, round)
	if s.RoundErrorAt != nil {
		w.f("round: PUTs failing since %s (%s)", ago(st.Now, s.RoundErrorAt), s.RoundError)
	}
	if s.ErrorAt != nil {
		w.f("last error: %s, %s", s.ErrorClass, ago(st.Now, s.ErrorAt))
	} else {
		w.f("last error: none")
	}
	membersLines(w, st, p.members)
	p.closings.line(w)
	w.f("platform workspaces: %d", len(st.Workspaces))
	for _, ws := range st.Workspaces {
		state := ws.Status
		if state == "" {
			state = "unknown"
		}
		extra := ""
		if !ws.Local {
			extra += " no_local_workspace"
		}
		if ws.NotFoundSince != nil {
			extra += " not_found_since=" + stamp(*ws.NotFoundSince)
		}
		if ws.ParkedAt != nil {
			extra += " parked=" + stamp(*ws.ParkedAt)
		}
		if ws.SnapshotError != "" {
			extra += fmt.Sprintf(" snapshot_failing=%s tries=%d", ws.SnapshotError, ws.SnapshotTries)
		}
		if ws.EventsError != "" {
			extra += fmt.Sprintf(" events_failing=%s since=%s tries=%d", ws.EventsError, stamp(*ws.EventsErrorAt), ws.EventsTries)
		}
		if ws.EventsNotFoundSince != nil {
			extra += " events_not_found_since=" + stamp(*ws.EventsNotFoundSince)
		}
		if ws.Parked > 0 {
			extra += fmt.Sprintf(" events_parked=%s", strings.Join(ws.ParkedCodes, ","))
		}
		if ws.PendingSince != nil {
			extra += " events_pending_since=" + stamp(*ws.PendingSince)
		}
		w.f("  %s %s %s named %s, snapshot %s, events pending %d parked %d coalesced %d%s",
			ws.ID, ws.Kind, state, ago(st.Now, &ws.NamedAt), ago(st.Now, ws.SnapshotOKAt), ws.Pending, ws.Parked, ws.Coalesced, extra)
	}
	if p.entitlementsErr != nil {
		w.f("entitlements: unreadable: %v", p.entitlementsErr)
	} else {
		entitlementsLines(w, p.entitlements)
	}
	if p.trialErr != nil {
		w.f("trial key: unreadable: %v", p.trialErr)
	} else {
		trialKeyLines(w, p.trial, cfg, p.checks)
	}
	if p.cloudErr != nil {
		w.f("cloud: unreadable: %v", p.cloudErr)
	} else {
		cloudLines(w, p.cloud)
	}
	if p.settingsErr == nil {
		assistantsLines(w, p.settings)
	}
	// Person invitations into a recorded team are paused (the plan's DB6):
	// before the switch, B2b reads here how many of a team's will stop
	// being redeemable once a document names it. At enforce every one is
	// refused, into any workspace.
	var invited int64
	for _, i := range st.Invitations {
		invited += i.Pending
	}
	w.f("person invitations pending: %d in %d local teams", invited, len(st.Invitations))
	for _, i := range st.Invitations {
		state := "open"
		switch {
		case s.Enforcing():
			state = "refused (managed elsewhere)"
		case i.Recorded:
			state = "paused (a platform team)"
		}
		w.f("  %s pending %d %s", i.Team, i.Pending, state)
	}
	tokenStatusLines(w, st.Now, ts)
	if w.err != nil || !check {
		return w.err
	}
	found := statusFindings(st, cfg, loaded, published, lerr, files)
	found = append(found, membersFindings(st, p.members)...)
	found = append(found, p.closings.findings(st.Now, st.State.ModeChangedAt)...)
	found = append(found, tokenFindings(st.Now, s.On(), ts)...)
	if p.settingsErr != nil {
		found = append(found, fmt.Sprintf("the settings part's state could not be read: %v", p.settingsErr))
	} else {
		found = append(found, settingsFindings(p.settings)...)
	}
	if p.entitlementsErr != nil {
		found = append(found, fmt.Sprintf("the entitlements part's state could not be read: %v", p.entitlementsErr))
	} else {
		found = append(found, entitlementsFindings(p.entitlements)...)
	}
	if p.trialErr != nil {
		found = append(found, fmt.Sprintf("the trial key's state could not be read: %v", p.trialErr))
	} else {
		found = append(found, trialKeyFindings(p.trial)...)
	}
	if p.cloudErr != nil {
		found = append(found, fmt.Sprintf("Wappie Cloud's state could not be read: %v", p.cloudErr))
	} else {
		found = append(found, cloudFindings(p.cloud)...)
	}
	for _, f := range found {
		w.f("finding: %s", f)
	}
	if w.err != nil {
		return w.err
	}
	if len(found) > 0 {
		return exitError{code: 1}
	}
	return nil
}

// statusFindings are --check's: each a line naming what to look at, never
// a value of the secret or a name.
func statusFindings(st store.ContractStatus, cfg config.Contract, loaded membership.Loaded, published bool, lerr error, files sealed) []string {
	var out []string
	s, now := st.State, st.Now
	older := func(at *time.Time, d time.Duration) bool { return at == nil || now.Sub(*at) > d }
	if s.ErrorAt != nil && now.Sub(*s.ErrorAt) <= checkErrors {
		out = append(out, fmt.Sprintf("a contract ERROR in the last day: %s at %s", s.ErrorClass, stamp(*s.ErrorAt)))
	}
	if cfg.ModeBelow(s.Mode) {
		out = append(out, fmt.Sprintf("the mode is %s, and WS_CONTRACT_EXPECTED_MODE says %s", s.Mode, cfg.ExpectedMode))
	}
	if s.On() {
		// Each bound counts from the later of its time and the switch to
		// the mode: the leader starts within seconds of it, so a feed never
		// read, or last read before an off period, is a finding only once
		// the switch is older than the bound.
		since := func(at *time.Time) *time.Time {
			if at == nil || at.Before(s.ModeChangedAt) {
				return &s.ModeChangedAt
			}
			return at
		}
		if older(since(s.FeedReadAt), checkFeedRead) {
			out = append(out, fmt.Sprintf("the feed was last read %s (the platform alerts after 10 minutes)", ago(now, s.FeedReadAt)))
		}
		if older(since(s.PublishedThrough), checkPublished) {
			out = append(out, fmt.Sprintf("published_through is %s", ago(now, s.PublishedThrough)))
		}
		if s.RoundErrorAt != nil && st.Held > st.Followed && older(since(s.RoundErrorAt), checkRound) {
			out = append(out, fmt.Sprintf("%d held subs not followed: their PUTs have failed since %s (%s)",
				st.Held-st.Followed, stamp(*s.RoundErrorAt), s.RoundError))
		}
		for _, ws := range st.Workspaces {
			why := ""
			if ws.SnapshotError != "" {
				why = fmt.Sprintf("; the last one sent: %s", ws.SnapshotError)
			}
			// Parked events are told, whatever the workspace's status, while
			// they last (housekeeping drops them 30 days after they were
			// written), counted as a snapshot's park is: at once for one
			// since the switch to the mode, after checkParked for one from
			// before it.
			if ws.Parked > 0 && ws.ParkedLatest != nil &&
				(!ws.ParkedLatest.Before(s.ModeChangedAt) || now.Sub(s.ModeChangedAt) > checkParked) {
				out = append(out, fmt.Sprintf("workspace %s has %d events parked, the last at %s (%s): they are not sent",
					ws.ID, ws.Parked, stamp(*ws.ParkedLatest), strings.Join(ws.ParkedCodes, ",")))
			}
			switch {
			case ws.EventsErrorAt != nil && older(since(ws.EventsErrorAt), checkEvents):
				out = append(out, fmt.Sprintf("workspace %s's events have had no verdict for over %d minutes, since %s (%s)",
					ws.ID, int(checkEvents/time.Minute), stamp(*ws.EventsErrorAt), ws.EventsError))
			case ws.PendingSince != nil && older(since(ws.PendingSince), checkEvents):
				// The backstop, whatever the cause: the queue records no
				// failure when the sender's own store calls fail, nor when
				// no leader sends at all.
				out = append(out, fmt.Sprintf("workspace %s has %d events pending for over %d minutes, the oldest written at %s: they are not delivered",
					ws.ID, ws.Pending, int(checkEvents/time.Minute), stamp(*ws.PendingSince)))
			}
			if ws.ParkedAt != nil {
				// A park is told whatever the workspace's status: nothing is
				// sent of it until a document names it again (not_found), a
				// restart or a leader's start. One from before the switch,
				// which the leader's start releases, only once the switch
				// is older than checkParked.
				if !ws.ParkedAt.Before(s.ModeChangedAt) || now.Sub(s.ModeChangedAt) > checkParked {
					out = append(out, fmt.Sprintf("workspace %s is parked since %s: its snapshots are not sent%s", ws.ID, stamp(*ws.ParkedAt), why))
				}
				continue
			}
			if ws.Status == "closed" {
				continue
			}
			last := ws.SnapshotOKAt
			if last == nil {
				last = &ws.NamedAt
			}
			if older(since(last), checkSnapshot) {
				out = append(out, fmt.Sprintf("workspace %s has no snapshot accepted for over %d minutes (the platform alerts after 90)%s",
					ws.ID, int(checkSnapshot/time.Minute), why))
			}
		}
	}
	switch {
	case lerr != nil:
		out = append(out, fmt.Sprintf("the server's published secrets cannot be read: %v", lerr))
	case published && loaded.Error != "none" && loaded.Error != membership.StepMissing:
		out = append(out, fmt.Sprintf("the server's last secret load failed at step %s", loaded.Error))
	case published && files.present && (loaded.Current != files.current || loaded.Other != files.other):
		out = append(out, fmt.Sprintf("the server holds current=%s other=%s, the files are current=%s other=%s",
			loaded.Current, loaded.Other, files.current, files.other))
	case !published && cfg.Configured() && files.present:
		out = append(out, "a secret is installed but the server has published no load")
	}
	if !s.Observed() {
		path := cfg.SecretFile
		if path == "" {
			path = defaultSealedSecret
		}
		if _, err := os.Lstat(path); err == nil {
			out = append(out, "contract never observed but a secret is installed")
		}
	}
	return out
}

// membersStatus is what status reads of the memberships beside
// store.ContractStatus. Each part that cannot be read is a finding, never
// the end of the report.
type membersStatus struct {
	holds                        []store.Hold
	kept                         []store.KeptService
	people                       store.ContractPeople
	holdsErr, keptErr, peopleErr error
}

func readMembers(ctx context.Context, c *store.Contract) membersStatus {
	var m membersStatus
	m.holds, m.holdsErr = c.Holds(ctx, true)
	m.kept, m.keptErr = c.KeptServices(ctx)
	m.people, m.peopleErr = c.People(ctx)
	return m
}

// membersLines are the apply's lines, the open holds', the kept service
// accounts' and what a document suspended. Below enforce nothing is applied,
// so what waits is not said.
func membersLines(w *lines, st store.ContractStatus, m membersStatus) {
	if st.ApplyReadGeneration == nil {
		w.f("apply: no dry run read")
	} else {
		w.f("apply: dry run read for %s at %s by %s", st.ApplyReadGeneration, stamp(*st.ApplyReadAt), st.ApplyReadBy)
	}
	if st.State.Enforcing() {
		oldest := ""
		if st.ApplyPendingSince != nil {
			oldest = fmt.Sprintf(", the oldest since %s (%s)", stamp(*st.ApplyPendingSince), applyWhy(st))
		}
		w.f("applies pending: %d%s", st.ApplyPending, oldest)
		w.f("parts held: %d", len(st.ApplyParts))
		for _, p := range st.ApplyParts {
			w.f("  sub=%s for=%s since=%s", p.Sub, p.Reason, stamp(p.Since))
		}
		w.f("workspaces pending: %d", st.ApplyWorkspaces)
		if m.peopleErr == nil && len(m.people.OrphanKeys) > 0 {
			w.f("orphan service accounts with a number's last key: %d", len(m.people.OrphanKeys))
			for _, o := range m.people.OrphanKeys {
				w.f("  service workspace=%s user=%s numbers=%d", o.Workspace, o.User, o.Count)
			}
		}
	}
	oldest := ""
	if st.HoldsOpen > 0 {
		oldest = ", oldest " + age(st.Now, st.HoldsSince)
	}
	w.f("holds: %d open%s; %d not told to the platform", st.HoldsOpen, oldest, st.HoldsUntold)
	if m.holdsErr != nil {
		w.f("holds: unreadable: %v", m.holdsErr)
	}
	for _, h := range m.holds {
		w.f("  hold %s workspace=%s for=%s opened=%s told=%s", h.ID, h.Workspace, h.Reasons(), age(st.Now, &h.OpenedAt), age(st.Now, h.ToldAt))
	}
	if m.keptErr != nil {
		w.f("kept services: unreadable: %v", m.keptErr)
	} else {
		w.f("kept services: %d", len(m.kept))
		for _, k := range m.kept {
			w.f("  service workspace=%s user=%s since %s", k.Workspace, k.User, stamp(k.KeptAt))
		}
	}
	if m.peopleErr != nil {
		w.f("members: unreadable: %v", m.peopleErr)
	} else {
		w.f("suspended by a document: %d accounts, %d teams", m.people.Suspended, st.TeamsSuspended)
	}
}

// applyWhy is the class a pending apply is named with.
func applyWhy(st store.ContractStatus) string {
	if st.ApplyError == "" {
		return "no failure recorded"
	}
	return st.ApplyError
}

// membersFindings are --check's of the memberships: by ids, counts and times
// only.
func membersFindings(st store.ContractStatus, m membersStatus) []string {
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	s, now := st.State, st.Now
	if st.HoldsOpen > 0 {
		add("%d removals held, the oldest since %s: whatserverd contract holds", st.HoldsOpen, stamp(*st.HoldsSince))
	}
	if st.HoldsUntold > 0 {
		add("%d removals held or once held, not told to the platform", st.HoldsUntold)
	}
	for _, a := range st.AnswersBehind {
		// Between the two, never from now: an answer computed before the
		// document may come just after it, and stays the last one until
		// somebody asks again, which may be days.
		if a.At.Sub(a.StoredAt) > checkApply {
			add("sub %s answers version %d, older than the stored %d, since %s", a.Sub, a.Version, a.Stored, stamp(a.At))
		}
	}
	for _, k := range m.kept {
		if k.CanEnd {
			add("a person holds every key kept service %s keeps: have them open an old message, then contract services end", k.User)
		}
	}
	for _, err := range []error{m.holdsErr, m.keptErr, m.peopleErr} {
		if err != nil {
			add("the memberships' state could not be read: %v", err)
		}
	}
	if !s.Enforcing() {
		return out
	}
	// What waits counts from the switch to enforce, if that is later.
	late := func(at time.Time) bool {
		if at.Before(s.ModeChangedAt) {
			at = s.ModeChangedAt
		}
		return now.Sub(at) > checkApply
	}
	if st.ApplyPendingSince != nil && late(*st.ApplyPendingSince) {
		add("%d documents not applied, the oldest stored %s (%s)", st.ApplyPending, stamp(*st.ApplyPendingSince), applyWhy(st))
	}
	for _, p := range st.ApplyParts {
		if late(p.Since) {
			add("sub %s has a part held since %s (%s)", p.Sub, stamp(p.Since), p.Reason)
		}
	}
	for _, c := range st.ApplyClosings {
		if late(c.Since) {
			add("team %s is closed at the platform and still open here, since %s", c.Team, stamp(c.Since))
		}
	}
	if s.GenerationConfirmed && s.Generation != nil && (st.ApplyReadGeneration == nil || *st.ApplyReadGeneration != *s.Generation) {
		add("the generation was confirmed and its dry run not read: contract apply -dry-run, then -read")
	}
	for _, team := range m.people.Ownerless {
		add("team %s has no active owner", team)
	}
	if n := len(m.people.Unlinked); n > 0 {
		add("%d people in teams have no platform account", n)
	}
	if m.people.UnknownInviters > 0 {
		add("%d service accounts have no known inviter", m.people.UnknownInviters)
	}
	return out
}

// sealed is what the secret's files on disk say.
type sealed struct {
	// present: the current file is there.
	present               bool
	state, current, other string
}

// sealedFiles reads the files' fingerprints as the server would publish
// them, and the installer's state file.
func sealedFiles(cfg config.Contract) sealed {
	out := sealed{state: "none", current: "none", other: "none"}
	fingerprint := func(path string) (string, bool) {
		if path == "" {
			return "none", false
		}
		b, err := os.ReadFile(path) //nolint:gosec // G304: the configured secret files
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return "none", false
		case err != nil:
			return "unreadable", true
		case !cfg.Sealed():
			return "plaintext", true
		}
		return membership.Fingerprint(b), true
	}
	out.current, out.present = fingerprint(cfg.SecretFile)
	out.other, _ = fingerprint(cfg.SecretOtherFile)
	if cfg.SecretFile != "" {
		state, err := membership.SealDir(filepath.Dir(cfg.SecretFile)).State()
		switch {
		case err != nil:
			out.state = "disagrees"
		case state == membership.StateNone:
			out.state = "none"
		default:
			out.state = string(state)
		}
	}
	return out
}

// readLoaded reads what the server published of its secrets, false when
// it published nothing there.
func readLoaded(path string) (membership.Loaded, bool, error) {
	var l membership.Loaded
	if path == "" {
		return l, false, nil
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: the configured published file
	if errors.Is(err, fs.ErrNotExist) {
		return l, false, nil
	}
	if err != nil {
		return l, false, err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "pid":
			l.PID, _ = strconv.Atoi(v) //nolint:errcheck // a bad pid reads as 0
		case "loaded_at":
			l.LoadedAt, _ = time.Parse(time.RFC3339, v) //nolint:errcheck // a bad time reads as zero
		case "reloads":
			l.Reloads, _ = strconv.Atoi(v) //nolint:errcheck // a bad count reads as 0
		case "current":
			l.Current = v
		case "other":
			l.Other = v
		case "error":
			l.Error = v
		}
	}
	return l, true, sc.Err()
}

// contractDiffCommand is contract diff [--tenant T].
func contractDiffCommand(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("contract diff", flag.ContinueOnError)
	tenant := fs.String("tenant", "", "only the differences that name this workspace")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{arg: "contract diff " + strings.Join(fs.Args(), " ")}
	}
	var only uuid.UUID
	if *tenant != "" {
		id, err := uuid.Parse(*tenant)
		if err != nil {
			return errors.New("contract diff: --tenant takes a workspace id")
		}
		only = id
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	a, closeAll, err := setupCurrent(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	return contractDiff(ctx, store.NewContract(a.pools.API), only, out)
}

// contractDiff prints every difference, one line each, by ids, roles and
// counts: what enforce would change, and the local teams no document names.
func contractDiff(ctx context.Context, c *store.Contract, tenant uuid.UUID, out io.Writer) error {
	diffs, err := c.Differences(ctx, tenant)
	if err != nil {
		return err
	}
	w := &lines{w: out}
	for _, d := range diffs {
		attrs := membership.DifferenceAttrs(d)
		var b strings.Builder
		fmt.Fprint(&b, attrs[1])
		for i := 2; i+1 < len(attrs); i += 2 {
			fmt.Fprintf(&b, " %v=%v", attrs[i], attrs[i+1])
		}
		w.f("%s", b.String())
	}
	w.f("%d differences", len(diffs))
	return w.err
}

// contractModeCommand is contract mode off|observe, and contract mode
// enforce -digest HEX -by NAME.
func contractModeCommand(args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == store.ContractEnforce {
		run, err := enforceArgs(args[1:])
		if err != nil {
			return err
		}
		return runCurrent(run, out)
	}
	if len(args) != 1 || (args[0] != store.ContractOff && args[0] != store.ContractObserve) {
		return usageError{arg: "contract mode " + strings.Join(args, " ")}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	a, closeAll, err := setupCurrent(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	ready := func() error { return observeReady(a.cfg.Contract, running) }
	return contractMode(ctx, store.NewContract(a.pools.API), args[0], ready, out)
}

// exitNotReady is contract mode observe's refusal: the server cannot take
// part in the contract yet, and nothing changed.
const exitNotReady = 3

// enforceArgs is contract mode enforce -digest HEX -by NAME.
func enforceArgs(args []string) (contractRun, error) {
	const name = "mode enforce"
	var hex, by *string
	err := operatorArgs(name, args, func(fs *flag.FlagSet) {
		hex = fs.String("digest", "", "the digest of the dry run that was read")
		by = byFlag(fs)
	})
	if err != nil {
		return nil, err
	}
	if *hex == "" {
		return nil, exitError{code: exitUsage,
			err: errors.New("contract mode enforce needs the dry run's digest: run whatserverd contract apply -dry-run first")}
	}
	digest, err := digestArg(*hex)
	if err != nil {
		return nil, badArgs(name, "%w", err)
	}
	if err := needBy(name, *by); err != nil {
		return nil, err
	}
	return func(ctx context.Context, c *store.Contract, out io.Writer) error {
		return contractEnforce(ctx, c, digest, *by, out)
	}, nil
}

// contractEnforce switches from observe to enforce, for the operator by,
// when the dry run taken again has digest and the store's gate lets it. It
// applies nothing: the server's next pass does.
func contractEnforce(ctx context.Context, c *store.Contract, digest [32]byte, by string, out io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, planTimeout)
	defer cancel()
	change, err := c.SwitchToEnforce(ctx, digest, by)
	if err != nil {
		return planRefusal("mode", err, out)
	}
	w := &lines{w: out}
	if !change.Changed {
		w.f("contract mode: already %s; nothing changed", change.To)
		return w.err
	}
	w.f("contract mode: %s -> %s", change.From, change.To)
	w.f("digest %x", digest)
	return w.err
}

// modeWait says what a switch to off or observe that ran out of time did.
// The database's own timeouts undo it. When the command's own time ends, the
// commit may have been on its way.
func modeWait(err error) error {
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr) && (pgErr.Code == "57014" || pgErr.Code == "55P03"):
		return errors.New("contract mode: busy; run it again; nothing changed")
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("contract mode: the database did not answer in time; see whatserverd contract status, and run it again")
	}
	return err
}

// contractMode switches the mode to off or observe and says what the switch
// did. A switch from off to observe asks ready first and refuses, exit
// exitNotReady with nothing changed, on its error: once the contract was
// observed, a new account is refused 503 platform_unavailable while the
// server has no transport or no secret, in every mode, until 0051's
// down-step. From enforce it asks nothing: the way back must work with the
// server, its secret and the platform all gone.
func contractMode(ctx context.Context, c *store.Contract, mode string, ready func() error, out io.Writer) error {
	if mode == store.ContractObserve && ready != nil {
		state, err := c.State(ctx)
		if err != nil {
			return err
		}
		if state.Mode == store.ContractOff {
			if err := ready(); err != nil {
				return exitError{code: exitNotReady, err: err}
			}
		}
	}
	change, err := c.SetMode(ctx, mode)
	if errors.Is(err, store.ErrContractModeStep) {
		return exitError{code: 1,
			err: errors.New("contract mode: at enforce, go back to observe first: whatserverd contract mode observe; nothing changed")}
	}
	if err != nil {
		return modeWait(err)
	}
	w := &lines{w: out}
	if !change.Changed {
		w.f("contract mode: already %s; nothing changed", change.To)
		return w.err
	}
	w.f("contract mode: %s -> %s", change.From, change.To)
	if change.From == store.ContractEnforce {
		wayBackLines(ctx, w, c)
	}
	if change.To == store.ContractOff {
		// The token mode goes off in the same transaction, always: B2b's
		// undo runs this and must never see it refuse.
		w.f("tokens mode: off (with the contract)")
	}
	if change.From == store.ContractOff {
		w.f("events to send now: %d (undelivered from before the pause, and deletions, recoveries and purges while off)", change.ToSend)
		w.f("events held back for good: %d (pauses, strandings and moves while off)", change.HeldBack)
	}
	if change.SettingsOff {
		// Settings already off left the platform told when they went off
		// (--platform-told); this switch did not.
		w.f("settings: off with it")
		if sst, err := c.SettingsState(ctx); err == nil && sst.FirstReadAt != nil {
			w.f("the platform watches the command feed since %s: tell it", stamp(*sst.FirstReadAt))
		}
	}
	return w.err
}

// wayBackLines say what a switch from enforce to observe leaves. What stays
// is left out when it cannot be read: the switch is done.
func wayBackLines(ctx context.Context, w *lines, c *store.Contract) {
	w.f("refusals lift within 5 seconds; nothing more is applied")
	st, err := c.Status(ctx)
	people, perr := c.People(ctx)
	if err == nil && perr == nil {
		w.f("what enforce already did stays: %d accounts disabled, %d workspaces suspended, %d removals held (whatserverd contract holds)",
			people.Suspended, st.TeamsSuspended, st.HoldsOpen)
	}
	w.f("tell the platform: it stops invitations and names each removal, made here by command")
}

// observeReady says why the server cannot observe yet, or nil: a transport
// configured, and what the server published of its secrets
// (WS_CONTRACT_LOADED_FILE) names a current one, with no error, under a
// process still running (B2a's settings and restart, then the owner's
// install).
func observeReady(cfg config.Contract, alive func(pid int) bool) error {
	return readyFor("contract mode observe", cfg, alive)
}

// readyFor is observeReady's check for the command cmd, which its refusal
// names: contract tokens on asks it too.
func readyFor(cmd string, cfg config.Contract, alive func(pid int) bool) error {
	if !cfg.Configured() {
		return fmt.Errorf("%s: not ready: no transport is configured (WS_CONTRACT_SOCKET); nothing changed", cmd)
	}
	l, published, err := readLoaded(cfg.LoadedFile)
	switch {
	case err != nil:
		return fmt.Errorf("%s: not ready: cannot read what the server published of its secrets: %w; nothing changed", cmd, err)
	case !published:
		return fmt.Errorf("%s: not ready: the server published no secrets (is it running with the contract's settings?); nothing changed", cmd)
	case l.Error != "none" || l.Current == "" || l.Current == "none":
		return fmt.Errorf("%s: not ready: the server holds no secret (current=%s error=%s); nothing changed", cmd, l.Current, l.Error)
	case !alive(l.PID):
		return fmt.Errorf("%s: not ready: the server that published its secrets (pid %d) is not running; nothing changed", cmd, l.PID)
	}
	return nil
}

// running reports whether a process pid runs: one that may not be
// signalled by this user runs too.
func running(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	err = p.Signal(syscall.Signal(0))
	return err == nil || errors.Is(err, syscall.EPERM)
}

// lines writes one line per call and keeps the first error.
type lines struct {
	w   io.Writer
	err error
}

func (l *lines) f(format string, args ...any) {
	if l.err == nil {
		_, l.err = fmt.Fprintf(l.w, format+"\n", args...)
	}
}

// stamp is a time as status prints it.
func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// ago is how long before now t was, or never.
func ago(now time.Time, t *time.Time) string {
	if t == nil {
		return "never"
	}
	d := now.Sub(*t).Round(time.Second)
	if d < 0 {
		return fmt.Sprintf("%s ahead (%s)", -d, stamp(*t))
	}
	return fmt.Sprintf("%s ago (%s)", d, stamp(*t))
}
