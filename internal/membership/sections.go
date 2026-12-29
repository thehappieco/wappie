package membership

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/relink"
	"whatserver2/internal/store"
)

// The sections' sender (the spec's 14.2, "Cadence"; the plan's 5.2): the
// leader's one sender of every recorded workspace's numbers section, and
// of every followed person's document (person.go), as the snapshots'
// (snapshots.go): at the leader's start, within
// sectionDebounce of a change it shows (a dirty notice of the snapshot's,
// members included, or 0052's own), within connectionDebounce of a
// connection that only flipped between online and offline, at once after
// an act or a reset (their transactions make it due now), when the pairing
// look finds a pending row's pairing changed, and sectionEvery after its
// last accepted one; in the order they are due, at the round's pace. Each
// takes its state_seq first, in its own measuring transaction, so a
// section at or above an act's seq shows it (DS3).
//
// It also sends Wappie Cloud's installations section (R7): the leader
// stays the only contract client, and Cloud (wappie-billing) measures the
// document into contract_cloud_sections. With Cloud fresh, Cloud's
// document goes as it is, at its seq; stale or off, a stand-in of its
// last data with accepts [] at a seq of the leader's; with no document of
// Cloud's, nothing (sendInstallations). It looks at Cloud's freshness
// every cloudLook, and when Cloud goes stale makes every installations
// section with a document due at once, so the console stops offering
// Cloud's kinds within seconds.

// rendered are the sections this binary sends. The sender picks only
// their rows, so a row of a section a later binary adds never holds it in
// a loop after a rollback (DS25).
var rendered = []string{kc.SectionNumbers, kc.SectionInstallations, kc.SectionIntegrations, kc.SectionMCP}

// Renders reports whether this binary sends section: contract settings
// status --check owes nothing of a row it never sends.
func Renders(section string) bool { return slices.Contains(rendered, section) }

// sectionSender is one leader's sender of the settings sections, and of
// the persons' documents (person.go), as one sender.
type sectionSender struct {
	sw *settingsWork
	// pending is what each workspace's last section sent said of its
	// registrations: the pairing look compares the process's view with it.
	pending map[uuid.UUID]pendingSent
	// leftOut is how many notices each person's last document left out,
	// for its ERROR once.
	leftOut map[uuid.UUID]int
	// warned spaces the WARNs of failed sends.
	warned time.Time
	// dropped is, per section and workspace, the rows its last section
	// left out because the wire refuses them: their ERROR is logged once
	// per run.
	dropped map[string]string
	// relinkable is, per workspace, what its last section sent of each
	// live logged-out number's can_relink that no row change shows: a
	// pairing's start and end, and a half of its identity whatsmeow's map
	// learns, change it as the pending rows' change.
	relinkable map[uuid.UUID]map[uuid.UUID]relinkLook
	// cloudFresh is Wappie Cloud's freshness at the last look (lookCloud),
	// cloudLooked whether a look succeeded yet, cloudWarned spaces the
	// WARNs of a look that failed.
	cloudFresh  bool
	cloudLooked bool
	cloudWarned time.Time
	// cloudStoodIn is whether a stand-in went since the last look: a stale
	// spell shorter than cloudLook that the looks never saw still took a
	// section above Cloud's document, and the next fresh look brings Cloud's
	// kinds back as a change from stale would.
	cloudStoodIn bool
}

// relinkLook is one live logged-out number as its section was sent:
// whether a pairing of it ran, and, for one with only half its identity
// that the map could not fill then, the halves stored (pn, lid), which
// the look gives the map again.
type relinkLook struct {
	pairing bool
	pn, lid string
}

// run sends sections until ctx ends.
func (s *sectionSender) run(ctx context.Context) {
	sw := s.sw
	l, c := sw.l, sw.l.Members.Contract
	cfg := sw.cfg
	minBack := or(l.BackoffMin, feedBackoffMin)
	wake := sw.sections.wake
	for {
		err := c.SectionsDue(ctx)
		if err == nil {
			err = c.PersonsDue(ctx)
		}
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return
		}
		l.log().Warn("contract: could not make the sections due at the settings' start", "error", err)
		if !pause(ctx, minBack, wake) {
			return
		}
	}
	lookAt := time.Now().Add(or(cfg.PairingLook, pairingLook))
	var cloudAt time.Time
	for ctx.Err() == nil {
		if !time.Now().Before(lookAt) {
			s.lookPairings(ctx)
			lookAt = time.Now().Add(or(cfg.PairingLook, pairingLook))
		}
		if !time.Now().Before(cloudAt) {
			s.lookCloud(ctx)
			cloudAt = time.Now().Add(or(cfg.CloudLook, cloudLook))
		}
		if !s.applyNotices(ctx) {
			if ctx.Err() != nil || !pause(ctx, minBack, wake) {
				return
			}
			continue
		}
		next, ok, err := c.NextSection(ctx, cfg.picks())
		var person store.ContractPersonDue
		var pok bool
		if err == nil {
			person, pok, err = c.NextPerson(ctx)
		}
		// The one due first goes first, a section before a person's
		// document due at the same time.
		personFirst := pok && person.Due && (!ok || !next.Due || person.DueAt.Before(next.DueAt))
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return
			}
			l.log().Warn("contract: could not read the sections due", "error", err)
			if !pause(ctx, minBack, wake) {
				return
			}
		case personFirst:
			if err := l.Members.paced(ctx); err != nil {
				return
			}
			if !s.sendPerson(ctx, person) && !pause(ctx, minBack, wake) {
				return
			}
		case ok && next.Due:
			if err := l.Members.paced(ctx); err != nil {
				return
			}
			if !s.send(ctx, next) && !pause(ctx, minBack, wake) {
				return
			}
		default:
			wait := min(snapshotIdle, max(time.Until(lookAt), 0), max(time.Until(cloudAt), 0))
			if ok {
				wait = min(wait, next.Wait)
			}
			if pok {
				wait = min(wait, person.Wait)
			}
			if !pause(ctx, wait, wake) {
				return
			}
		}
	}
}

// applyNotices makes the workspaces the notices named due within their
// debounce, and the persons' documents they may change; false when that
// could not be written (the notices are kept).
func (s *sectionSender) applyNotices(ctx context.Context) bool {
	return s.applySectionNotices(ctx) && s.applyPersonNotices(ctx)
}

// applyPersonNotices makes due within the section debounce the documents
// of the users whose notices changed (a "u:" payload: a notice raised,
// changed, seen or deleted), of those with an unseen notice in a workspace
// a change touched (a reader who lost Read, or a number deleted, hides a
// pause notice; a membership disabled hides them all), and of everyone on
// an "all" (an account's status shows or hides the pause notices it
// raised for others).
func (s *sectionSender) applyPersonNotices(ctx context.Context) bool {
	sw := s.sw
	c := sw.l.Members.Contract
	users, workspaces, all := sw.sections.takePersons()
	if len(users) == 0 && len(workspaces) == 0 && !all {
		return true
	}
	debounce := or(sw.cfg.SectionDebounce, sectionDebounce)
	var subs []uuid.UUID
	var err error
	if all {
		err = c.PersonsDirtyAll(ctx, debounce)
	}
	for _, ws := range workspaces {
		if err != nil {
			break
		}
		var of []uuid.UUID
		if of, err = c.PersonsOfWorkspace(ctx, ws); err != nil {
			break
		}
		subs = append(subs, of...)
	}
	if err == nil {
		err = c.PersonsDirty(ctx, subs, users, debounce)
	}
	if err != nil {
		sw.sections.givePersons(users, workspaces, all)
		if ctx.Err() == nil {
			sw.l.log().Warn("contract: could not make the changed persons' documents due", "error", err)
		}
		return false
	}
	return true
}

// applySectionNotices makes the sections the notices named due within
// their debounce, one statement per group and debounce (sectionDirt).
func (s *sectionSender) applySectionNotices(ctx context.Context) bool {
	sw := s.sw
	c := sw.l.Members.Contract
	dirts := sw.sections.take()
	for i, d := range dirts {
		debounce := or(sw.cfg.SectionDebounce, sectionDebounce)
		if d.slow {
			debounce = or(sw.cfg.ConnectionDebounce, connectionDebounce)
		}
		var err error
		if sections := d.sections(); sections == nil {
			err = c.SectionsDirty(ctx, d.ids, d.all, debounce)
		} else {
			err = c.SectionsDirtyIn(ctx, d.ids, d.all, sections, debounce)
		}
		if err != nil {
			sw.sections.give(dirts[i:])
			if ctx.Err() == nil {
				sw.l.log().Warn("contract: could not make the changed workspaces' sections due", "error", err)
			}
			return false
		}
	}
	return true
}

// lookPairings makes due, within the debounce, each workspace whose last
// section sent a pending row the process now sees otherwise: a pairing
// that started or ended, or a retry that became possible or not; and each
// whose live logged-out number's can_relink may have changed with no row
// change: a pairing of it that started or ended, or a half of its
// identity whatsmeow's map now knows (fillIdentities fills it at the
// send, as the relink's Check does).
func (s *sectionSender) lookPairings(ctx context.Context) {
	looks, book := s.sw.cfg.Numbers, s.sw.cfg.Identities
	if looks != nil {
		for ws, sent := range s.pending {
			for id, row := range sent {
				now := pendingOf(store.ContractPending{ID: id, Epoch: row.epoch}, looks)
				if now.Pairing != row.pairing || now.CanRetry != row.canRetry {
					s.sw.sections.dirty(ws.String())
					break
				}
			}
		}
	}
	if len(s.relinkable) == 0 {
		return
	}
	lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for ws, sent := range s.relinkable {
		for id, row := range sent {
			if looks != nil {
				if _, now := looks.PairingSince(id.String()); now != row.pairing {
					s.sw.sections.dirty(ws.String())
					break
				}
			}
			if book != nil && (row.pn != "" || row.lid != "") {
				if _, _, filled := relink.FillIdentity(lctx, book, jidOf(row.pn), jidOf(row.lid)); filled {
					s.sw.sections.dirty(ws.String())
					break
				}
			}
		}
	}
}

// lookCloud reads Wappie Cloud's freshness, on the database's clock, and
// when Cloud changed since the last look makes every installations section
// with a Cloud document due now. Fresh to stale: its stand-in, with
// accepts [], goes at once (the switch's off does the same in its own
// transaction). Stale to fresh: a section a stand-in took above Cloud's
// document waits, and Cloud is told to measure it ("i:"), so Cloud's kinds
// come back within seconds, not at the section cadence; one not taken goes
// again as it is. A stand-in sent since the last look counts as a change
// when Cloud is fresh: a stale spell shorter than cloudLook took a section
// above Cloud's document though no look saw it. The first look changes
// nothing: the sender's start made
// every section due. A look that fails keeps the last freshness, so the
// next one sees the change.
func (s *sectionSender) lookCloud(ctx context.Context) {
	l, c := s.sw.l, s.sw.l.Members.Contract
	fresh, err := c.CloudFresh(ctx)
	if err == nil && s.cloudLooked && (s.cloudFresh != fresh || fresh && s.cloudStoodIn) {
		if err = c.CloudSectionsDue(ctx); err == nil {
			if fresh {
				l.log().Info("contract: Wappie Cloud is fresh again; its installations sections are measured again")
			} else {
				l.log().Info("contract: Wappie Cloud went stale; its installations sections go with accepts []")
			}
		}
	}
	if err != nil {
		if ctx.Err() == nil && time.Since(s.cloudWarned) >= warnEvery {
			s.cloudWarned = time.Now()
			l.log().Warn("contract: could not look at Wappie Cloud's freshness", "error", err)
		}
		return
	}
	s.cloudFresh, s.cloudLooked = fresh, true
	if fresh {
		s.cloudStoodIn = false
	}
}

// send measures one workspace's numbers section, renders it, checks it,
// sends it and records what the platform answered (an installations
// section: sendInstallations). It reports false when no outcome could be
// stored, and the section is due as it was.
func (s *sectionSender) send(ctx context.Context, next store.ContractSectionDue) bool {
	switch next.Section {
	case kc.SectionInstallations:
		return s.sendInstallations(ctx, next)
	case kc.SectionIntegrations:
		return s.sendIntegrations(ctx, next)
	case kc.SectionMCP:
		return s.sendMCP(ctx, next)
	}
	sw := s.sw
	l, m := sw.l, sw.l.Members
	c, ws := m.Contract, next.Workspace
	read, ok, err := c.NumbersOf(ctx, ws)
	switch {
	case err != nil:
		if ctx.Err() != nil {
			return true
		}
		l.log().Warn("contract: could not read a workspace's numbers section", "workspace", ws, "error", err)
		_, stored := s.record(ctx, ws, store.SectionNumbers, next.Seq, next.DueAt, store.SnapshotFailed, "database")
		return stored
	case !ok:
		// Parked meanwhile, or no snapshot numbered yet (NextSection skips
		// both): nothing goes.
		return true
	}
	fillIdentities(ctx, &read, sw.cfg.Identities)
	doc, dropped, why, rule := numbersSection(read, sw.mode(), sw.cfg.Numbers)
	if why != "" {
		class := "local_invalid:" + why
		rec, stored := s.record(ctx, ws, store.SectionNumbers, read.Seq, read.MeasuredAt, store.SnapshotFailed, class)
		// Once per run, whichever leader, however many tries a change or a
		// restart asks for in between (which count none), as the snapshot's.
		if stored && rec.Recorded && rec.Before != class {
			attrs := []any{"workspace", ws, "reason", why, "items", len(read.Items), "pending", len(read.Pending)}
			if rule != nil {
				attrs = append(attrs, "rule", rule.Error())
			}
			l.log().Error("contract: a workspace's numbers section is not sent: Wappie would not send it", attrs...)
			if err := c.RecordError(ctx, store.ContractErrorSectionInvalid); err != nil && ctx.Err() == nil {
				l.log().Warn("contract: could not record an ERROR", "error", err)
			}
		}
		return stored
	}
	s.droppedRows(ctx, ws, kc.SectionNumbers, dropped)
	err = m.Client.PutSettings(ctx, doc)
	if ctx.Err() != nil {
		// The leader is stopping: the next sends again at its start.
		return true
	}
	s.remember(ws, read, doc)
	outcome, class := snapshotResult(err)
	rec, stored := s.record(ctx, ws, store.SectionNumbers, read.Seq, read.MeasuredAt, outcome, class)
	switch {
	case !rec.Recorded:
	case outcome == store.SnapshotAccepted:
		l.log().Debug("contract: numbers section accepted", "workspace", ws, "seq", read.Seq, "items", len(read.Items))
	case rec.Parked:
		attrs := []any{"workspace", ws, "class", class}
		if rec.NotFoundSince != nil {
			attrs = append(attrs, "not_found_since", rec.NotFoundSince.UTC().Format(time.RFC3339))
		}
		l.log().Error("contract: a workspace's numbers section is parked", attrs...)
		if err := c.RecordError(ctx, store.ContractErrorSectionParked); err != nil && ctx.Err() == nil {
			l.log().Warn("contract: could not record an ERROR", "error", err)
		}
	default:
		if time.Since(s.warned) >= warnEvery {
			s.warned = time.Now()
			l.log().Warn("contract: a numbers section was not accepted", append([]any{"workspace", ws, "tries", rec.Tries}, callAttrs(err)...)...)
		}
	}
	return stored
}

// sendInstallations sends one workspace's installations section, Wappie
// Cloud's (R7; store.CloudSectionOf decides which): Cloud fresh, its
// stored document at its seq, its accepts kept only in the mode on (the
// leader's mode: [] in read); Cloud stale or off, a stand-in of its last
// data, truncated and measured_at, with accepts [], at a seq the leader
// took on the workspace's one clock. Either is the kit's SettingsDoc of
// producer wappie-cloud with no snapshot_seq, checked as the platform
// reads it (sectionRule): one that fails is recorded local_invalid, never
// sent, with one ERROR per run. With no document of Cloud's nothing goes
// (counts nobody measured would be drawn as facts) and the section waits
// the section cadence; with Cloud's document below the section's seq
// (Cloud back after a stand-in), Cloud was told to measure, and the
// section is looked at again after cloudWait. It reports false when
// nothing could be stored, and the section is due as it was.
func (s *sectionSender) sendInstallations(ctx context.Context, next store.ContractSectionDue) bool {
	sw := s.sw
	l, m := sw.l, sw.l.Members
	c, ws := m.Contract, next.Workspace
	read, err := c.CloudSectionOf(ctx, ws)
	if err != nil {
		if ctx.Err() != nil {
			return true
		}
		l.log().Warn("contract: could not read a workspace's installations section", "workspace", ws, "error", err)
		_, stored := s.record(ctx, ws, store.SectionInstallations, next.Seq, next.DueAt, store.SnapshotFailed, "database")
		return stored
	}
	switch read.State {
	case store.CloudSectionNone, store.CloudSectionWait:
		wait := or(sw.cfg.SectionEvery, sectionEvery)
		if read.State == store.CloudSectionWait {
			wait = or(sw.cfg.CloudWait, cloudWait)
		}
		if err := c.SectionDeferred(ctx, ws, store.SectionInstallations, next.Seq, read.ReadAt, wait); err != nil {
			if ctx.Err() != nil {
				return true
			}
			l.log().Warn("contract: could not put off a workspace's installations section", "workspace", ws, "error", err)
			return false
		}
		return true
	}
	doc := installationsDoc(read, sw.mode())
	if why, rule := sectionRule(doc); why != "" {
		class := "local_invalid:" + why
		rec, stored := s.record(ctx, ws, store.SectionInstallations, read.Seq, read.ReadAt, store.SnapshotFailed, class)
		if stored && rec.Recorded && rec.Before != class {
			l.log().Error("contract: a workspace's installations section is not sent: Wappie would not send it",
				"workspace", ws, "reason", why, "rule", rule.Error(), "stand_in", read.State == store.CloudSectionStandIn)
			if err := c.RecordError(ctx, store.ContractErrorSectionInvalid); err != nil && ctx.Err() == nil {
				l.log().Warn("contract: could not record an ERROR", "error", err)
			}
		}
		return stored
	}
	err = m.Client.PutSettings(ctx, doc)
	if ctx.Err() != nil {
		// The leader is stopping: the next sends again at its start.
		return true
	}
	if read.State == store.CloudSectionStandIn {
		s.cloudStoodIn = true
	}
	outcome, class := snapshotResult(err)
	rec, stored := s.record(ctx, ws, store.SectionInstallations, read.Seq, read.ReadAt, outcome, class)
	switch {
	case !rec.Recorded:
	case outcome == store.SnapshotAccepted:
		l.log().Debug("contract: installations section accepted", "workspace", ws, "seq", read.Seq,
			"stand_in", read.State == store.CloudSectionStandIn, "accepts", len(doc.Accepts))
	case rec.Parked:
		attrs := []any{"workspace", ws, "class", class}
		if rec.NotFoundSince != nil {
			attrs = append(attrs, "not_found_since", rec.NotFoundSince.UTC().Format(time.RFC3339))
		}
		l.log().Error("contract: a workspace's installations section is parked", attrs...)
		if err := c.RecordError(ctx, store.ContractErrorSectionParked); err != nil && ctx.Err() == nil {
			l.log().Warn("contract: could not record an ERROR", "error", err)
		}
	default:
		if time.Since(s.warned) >= warnEvery {
			s.warned = time.Now()
			l.log().Warn("contract: an installations section was not accepted",
				append([]any{"workspace", ws, "tries", rec.Tries}, callAttrs(err)...)...)
		}
	}
	return stored
}

// sendIntegrations measures one workspace's integrations section (R4;
// store.IntegrationsOf), renders it (integrationsSection), checks it,
// sends it and records what the platform answered, as send does the
// numbers section's: one the kit would refuse is recorded local_invalid,
// never sent, with one ERROR per run; rows left out are one ERROR per run.
// It reports false when no outcome could be stored, and the section is
// due as it was.
func (s *sectionSender) sendIntegrations(ctx context.Context, next store.ContractSectionDue) bool {
	sw := s.sw
	l, m := sw.l, sw.l.Members
	c, ws := m.Contract, next.Workspace
	read, ok, err := c.IntegrationsOf(ctx, ws)
	switch {
	case err != nil:
		if ctx.Err() != nil {
			return true
		}
		l.log().Warn("contract: could not read a workspace's integrations section", "workspace", ws, "error", err)
		_, stored := s.record(ctx, ws, store.SectionIntegrations, next.Seq, next.DueAt, store.SnapshotFailed, "database")
		return stored
	case !ok:
		// Parked meanwhile, or no snapshot numbered yet: nothing goes.
		return true
	}
	doc, dropped, why, rule := integrationsSection(read, sw.mode(), sw.assistants(), sw.cfg.Assistants)
	if why != "" {
		class := "local_invalid:" + why
		rec, stored := s.record(ctx, ws, store.SectionIntegrations, read.Seq, read.MeasuredAt, store.SnapshotFailed, class)
		if stored && rec.Recorded && rec.Before != class {
			attrs := []any{"workspace", ws, "reason", why, "keys", len(read.Keys), "integrations", len(read.Integrations)}
			if rule != nil {
				attrs = append(attrs, "rule", rule.Error())
			}
			l.log().Error("contract: a workspace's integrations section is not sent: Wappie would not send it", attrs...)
			if err := c.RecordError(ctx, store.ContractErrorSectionInvalid); err != nil && ctx.Err() == nil {
				l.log().Warn("contract: could not record an ERROR", "error", err)
			}
		}
		return stored
	}
	s.droppedRows(ctx, ws, kc.SectionIntegrations, dropped)
	err = m.Client.PutSettings(ctx, doc)
	if ctx.Err() != nil {
		// The leader is stopping: the next sends again at its start.
		return true
	}
	outcome, class := snapshotResult(err)
	rec, stored := s.record(ctx, ws, store.SectionIntegrations, read.Seq, read.MeasuredAt, outcome, class)
	switch {
	case !rec.Recorded:
	case outcome == store.SnapshotAccepted:
		l.log().Debug("contract: integrations section accepted", "workspace", ws, "seq", read.Seq,
			"integrations", len(read.Integrations), "accepts", len(doc.Accepts))
	case rec.Parked:
		attrs := []any{"workspace", ws, "class", class}
		if rec.NotFoundSince != nil {
			attrs = append(attrs, "not_found_since", rec.NotFoundSince.UTC().Format(time.RFC3339))
		}
		l.log().Error("contract: a workspace's integrations section is parked", attrs...)
		if err := c.RecordError(ctx, store.ContractErrorSectionParked); err != nil && ctx.Err() == nil {
			l.log().Warn("contract: could not record an ERROR", "error", err)
		}
	default:
		if time.Since(s.warned) >= warnEvery {
			s.warned = time.Now()
			l.log().Warn("contract: an integrations section was not accepted",
				append([]any{"workspace", ws, "tries", rec.Tries}, callAttrs(err)...)...)
		}
	}
	return stored
}

// sendMCP measures one workspace's mcp section (R5; store.MCPOf), renders
// it (mcpSection), checks it, sends it and records what the platform
// answered, as sendIntegrations does the integrations section's: one the
// kit would refuse is recorded local_invalid, never sent, with one ERROR
// per run; rows left out, and seers with no sub, are one ERROR per run
// each. It reports false when no outcome could be stored, and the section
// is due as it was.
func (s *sectionSender) sendMCP(ctx context.Context, next store.ContractSectionDue) bool {
	sw := s.sw
	l, m := sw.l, sw.l.Members
	c, ws := m.Contract, next.Workspace
	read, ok, err := c.MCPOf(ctx, ws)
	switch {
	case err != nil:
		if ctx.Err() != nil {
			return true
		}
		l.log().Warn("contract: could not read a workspace's mcp section", "workspace", ws, "error", err)
		_, stored := s.record(ctx, ws, store.SectionMCP, next.Seq, next.DueAt, store.SnapshotFailed, "database")
		return stored
	case !ok:
		// Parked meanwhile, or no snapshot numbered yet: nothing goes.
		return true
	}
	doc, dropped, seers, why, rule := mcpSection(read, sw.mode(), sw.assistants(), sw.cfg.Assistants)
	if why != "" {
		class := "local_invalid:" + why
		rec, stored := s.record(ctx, ws, store.SectionMCP, read.Seq, read.MeasuredAt, store.SnapshotFailed, class)
		if stored && rec.Recorded && rec.Before != class {
			attrs := []any{"workspace", ws, "reason", why, "connections", len(read.Connections), "activity", len(read.Activity)}
			if rule != nil {
				attrs = append(attrs, "rule", rule.Error())
			}
			l.log().Error("contract: a workspace's mcp section is not sent: Wappie would not send it", attrs...)
			if err := c.RecordError(ctx, store.ContractErrorSectionInvalid); err != nil && ctx.Err() == nil {
				l.log().Warn("contract: could not record an ERROR", "error", err)
			}
		}
		return stored
	}
	s.droppedRows(ctx, ws, kc.SectionMCP, dropped)
	s.droppedRows(ctx, ws, mcpSeers, seers)
	err = m.Client.PutSettings(ctx, doc)
	if ctx.Err() != nil {
		// The leader is stopping: the next sends again at its start.
		return true
	}
	outcome, class := snapshotResult(err)
	rec, stored := s.record(ctx, ws, store.SectionMCP, read.Seq, read.MeasuredAt, outcome, class)
	switch {
	case !rec.Recorded:
	case outcome == store.SnapshotAccepted:
		l.log().Debug("contract: mcp section accepted", "workspace", ws, "seq", read.Seq,
			"connections", len(read.Connections), "accepts", len(doc.Accepts))
	case rec.Parked:
		attrs := []any{"workspace", ws, "class", class}
		if rec.NotFoundSince != nil {
			attrs = append(attrs, "not_found_since", rec.NotFoundSince.UTC().Format(time.RFC3339))
		}
		l.log().Error("contract: a workspace's mcp section is parked", attrs...)
		if err := c.RecordError(ctx, store.ContractErrorSectionParked); err != nil && ctx.Err() == nil {
			l.log().Warn("contract: could not record an ERROR", "error", err)
		}
	default:
		if time.Since(s.warned) >= warnEvery {
			s.warned = time.Now()
			l.log().Warn("contract: an mcp section was not accepted",
				append([]any{"workspace", ws, "tries", rec.Tries}, callAttrs(err)...)...)
		}
	}
	return stored
}

// installationsDoc is read's installations section as the leader sends
// it: Wappie Cloud's producer, no snapshot_seq, the data as Cloud
// rendered it, and accepts Cloud's only for its document in the mode on
// (a stand-in's are [], never null).
func installationsDoc(read store.ContractCloudSection, mode string) kc.SettingsDoc {
	accepts := []string{}
	if read.State == store.CloudSectionDoc && mode == store.SettingsOn {
		accepts = append(accepts, read.Accepts...)
	}
	return kc.SettingsDoc{V: kc.SettingsV, Type: kc.SettingsType, App: App, Section: kc.SectionInstallations,
		Producer: kc.ProducerWappieCloud, WorkspaceID: read.Workspace.String(), StateSeq: read.Seq, SnapshotSeq: nil,
		MeasuredAt: kc.T(read.MeasuredAt), Truncated: read.Truncated, Accepts: accepts, Data: read.Data}
}

// mcpSeers is droppedRows' key for the connections of an mcp section
// whose seers with no sub it leaves out (the platform's P6), apart from
// its rows the wire refuses.
const mcpSeers = kc.SectionMCP + "/seen_by"

// droppedRows logs at ERROR, once per run for the same rows, and records
// for --check, the rows a section of ws leaves out because the wire refuses
// them: a bug of Wappie's, never a row of the database (numbersSection,
// integrationsSection, mcpSection; for mcpSeers, the connections whose
// seers with no sub it leaves out).
func (s *sectionSender) droppedRows(ctx context.Context, ws uuid.UUID, section string, dropped []uuid.UUID) {
	at := section + "/" + ws.String()
	if len(dropped) == 0 {
		delete(s.dropped, at)
		return
	}
	key := fmt.Sprint(dropped)
	if s.dropped[at] == key {
		return
	}
	if s.dropped == nil {
		s.dropped = map[string]string{}
	}
	s.dropped[at] = key
	l := s.sw.l
	attrs := []any{"workspace", ws, "rows", len(dropped), "first", dropped[0]}
	switch section {
	case kc.SectionIntegrations:
		l.log().Error("contract: a workspace's integrations section leaves out rows the wire refuses: it goes truncated", attrs...)
	case kc.SectionMCP:
		l.log().Error("contract: a workspace's mcp section leaves out rows the wire refuses: it goes truncated", attrs...)
	case mcpSeers:
		l.log().Error("contract: a workspace's mcp section leaves out who saw a connection with no sub: it goes truncated", attrs...)
	default:
		l.log().Error("contract: a workspace's numbers section leaves out rows the wire refuses: it goes truncated", attrs...)
	}
	if err := l.Members.Contract.RecordError(ctx, store.ContractErrorSectionInvalid); err != nil && ctx.Err() == nil {
		l.log().Warn("contract: could not record an ERROR", "error", err)
	}
}

// remember keeps what a section sent of its pending rows, with each one's
// epoch as read, for the pairing look.
func (s *sectionSender) remember(ws uuid.UUID, read store.ContractNumbers, doc kc.SettingsDoc) {
	s.rememberRelinkable(ws, read)
	var data struct {
		Pending []kc.PendingRegistration `json:"pending"`
	}
	if json.Unmarshal(doc.Data, &data) != nil || len(data.Pending) == 0 {
		delete(s.pending, ws)
		return
	}
	epochs := map[string]int{}
	for _, p := range read.Pending {
		epochs[p.ID.String()] = p.Epoch
	}
	sent := pendingSent{}
	for _, p := range data.Pending {
		if id, err := uuid.Parse(p.ID); err == nil {
			sent[id] = pendingRow{epoch: epochs[p.ID], pairing: p.Pairing, canRetry: p.CanRetry}
		}
	}
	s.pending[ws] = sent
}

// rememberRelinkable keeps, for the pairing look, each live logged-out
// number of read as it was sent (read's identities as fillIdentities left
// them): whether a pairing of it ran, and the halves of one whose identity
// the map could not fill.
func (s *sectionSender) rememberRelinkable(ws uuid.UUID, read store.ContractNumbers) {
	looks, book := s.sw.cfg.Numbers, s.sw.cfg.Identities
	sent := map[uuid.UUID]relinkLook{}
	if (looks != nil || book != nil) && !read.ItemsOver {
		for _, n := range read.Items {
			if n.Deleted || n.Status != "logged_out" {
				continue
			}
			var row relinkLook
			if looks != nil {
				_, row.pairing = looks.PairingSince(n.ID.String())
			}
			if book != nil && (n.PN != "") != (n.LID != "") {
				row.pn, row.lid = n.PN, n.LID
			}
			sent[n.ID] = row
		}
	}
	if len(sent) == 0 {
		delete(s.relinkable, ws)
		return
	}
	if s.relinkable == nil {
		s.relinkable = map[uuid.UUID]map[uuid.UUID]relinkLook{}
	}
	s.relinkable[ws] = sent
}

// sectionRule says why Wappie would not send doc, or "": a document the
// kit's Validate refuses (the platform reads it as strictly), or a body
// over the call's limit. Its words name a rule, never a value; the kit's
// refusal names the member that failed.
func sectionRule(doc kc.SettingsDoc) (string, error) {
	if err := doc.Validate(); err != nil {
		return "invalid", err
	}
	body, err := encodeData(doc)
	if err != nil {
		return "encode", err
	}
	if len(body) > kc.SettingsBodyLimit {
		return "too_large", fmt.Errorf("%d bytes", len(body))
	}
	return "", nil
}

// record stores an outcome of ws's section, and logs a failure to store
// it (false): the section is then due as it was, and sent again.
func (s *sectionSender) record(ctx context.Context, ws uuid.UUID, section string, seq int64, measured time.Time,
	outcome store.ContractSnapshotOutcome, class string) (store.ContractSnapshotRecord, bool) {
	sw := s.sw
	rec, err := sw.l.Members.Contract.SectionSent(ctx, ws, section, seq, measured, outcome, class, sw.cfg.sectionTimes())
	if err != nil {
		if ctx.Err() == nil {
			sw.l.log().Warn("contract: could not record a section's outcome", "workspace", ws, "section", section, "error", err)
		}
		return rec, false
	}
	return rec, true
}
