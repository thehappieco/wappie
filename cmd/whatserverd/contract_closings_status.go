package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/store"
)

// What contract status says of the closings, and --check finds: by ids,
// counts and times only.

const (
	// closingLate is how long after its date an approved closing may take.
	// The janitor passes once an hour.
	closingLate = 2 * time.Hour
	// checkClosing: a closing seen this long ago and not confirmed, at
	// enforce.
	checkClosing = 10 * time.Minute
	// checkCancelled: a closing cancelled this long ago that the platform
	// still says closed.
	checkCancelled = 24 * time.Hour
	// checkForgotten: a person forgotten this long ago and still
	// subscribed.
	checkForgotten = time.Hour
)

// closingsStatus is what status reads of the closings. A part that cannot be
// read is a finding, never the end of the report.
type closingsStatus struct {
	list store.ClosingList
	err  error
	// late are the blockers of each approved closing past closingLate, in
	// words.
	late map[uuid.UUID]string
	// alertsOff is why their mails are off, "" when they can be on.
	alertsOff string
}

// closingIsLate reports whether r is approved and not finished past its date.
func closingIsLate(now time.Time, r store.ClosingRow) bool {
	return r.Open() && r.ApprovedAt != nil && r.PurgeDueAt != nil && now.Sub(closingWentOn(r)) > closingLate
}

// closingWentOn is when an approved closing's purges began to be due.
func closingWentOn(r store.ClosingRow) time.Time { return latest(*r.PurgeDueAt, *r.ApprovedAt) }

func latest(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func (t closingTools) readClosings(ctx context.Context, c *store.Contract, now time.Time) closingsStatus {
	s := closingsStatus{late: map[uuid.UUID]string{}, alertsOff: t.alertsOff}
	if s.list, s.err = c.Closings(ctx, false); s.err != nil {
		return s
	}
	for _, r := range s.list.Closings {
		if closingIsLate(now, r) {
			d, err := t.look(ctx, c, r.Sub)
			s.late[r.Sub] = d.blockedBy(err)
		}
	}
	return s
}

// blockedBy is what keeps the closing from its end, in words, when a look
// ended with err.
func (d closingLooked) blockedBy(err error) string {
	if err != nil {
		return "its blockers could not be read"
	}
	words := make([]string, 0, len(d.Blockers)+1)
	for _, b := range d.Blockers {
		words = append(words, string(b))
	}
	if d.filesErr != nil {
		words = append(words, "the bucket could not be read")
	}
	if len(words) == 0 {
		return "nothing here blocks it"
	}
	return strings.Join(words, ", ")
}

func (s closingsStatus) line(w *lines) {
	if s.err != nil {
		w.f("closings: unreadable: %v", s.err)
		return
	}
	n := map[store.ClosingState]int{}
	for _, r := range s.list.Closings {
		n[r.State]++
	}
	approved := n[store.ClosingApproved] + n[store.ClosingHeld]
	w.f("closings: %d open (%d not confirmed, %d waiting for approval, %d approved), %d forgotten and not unsubscribed, %d cancelled",
		n[store.ClosingSeen]+n[store.ClosingWaiting]+approved, n[store.ClosingSeen], n[store.ClosingWaiting], approved,
		n[store.ClosingForgotten], n[store.ClosingCancelled])
}

// findings are --check's of the closings, at now, with the last switch of
// mode at switched.
func (s closingsStatus) findings(now, switched time.Time) []string {
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	if s.err != nil {
		add("the closings could not be read: %v", s.err)
		return out
	}
	enforcing := s.list.Mode == store.ContractEnforce
	waiting, open, unrecorded, first := 0, 0, 0, time.Time{}
	for _, r := range s.list.Closings {
		if r.State == store.ClosingWaiting {
			if ends := r.SeenAt.Add(closingDays); waiting == 0 || ends.Before(first) {
				first = ends
			}
			waiting++
		}
		switch {
		case r.State == store.ClosingNotRecorded:
			unrecorded++
		case r.Open():
			open++
		}
	}
	if waiting > 0 {
		add("%d closings wait for approval, the first of their 30 days ends %s", waiting, stamp(first))
	}
	if open > 0 && !enforcing {
		add("%d closings are open and the mode is %s: nothing goes on", open, s.list.Mode)
	}
	for _, r := range s.list.Closings {
		switch {
		case r.State == store.ClosingNotRecorded:
			if !enforcing || now.Sub(latest(r.SeenAt, switched)) > checkClosing {
				add("the stored document of %s says closed and no closing is recorded", r.Sub)
			}
			continue
		case r.State == store.ClosingCancelled:
			if r.StoredClosed && now.Sub(*r.CanceledAt) > checkCancelled {
				add("closing %s was cancelled and the platform still says closed", r.Sub)
			}
			continue
		case r.State == store.ClosingForgotten:
			if now.Sub(*r.ForgottenAt) > checkForgotten {
				add("closing %s is forgotten here and not unsubscribed since %s", r.Sub, stamp(*r.ForgottenAt))
			}
			continue
		case r.State == store.ClosingSeen && enforcing && now.Sub(latest(r.SeenAt, switched)) > checkClosing:
			add("closing %s is not confirmed since %s", r.Sub, stamp(r.SeenAt))
		}
		if why, late := s.late[r.Sub]; late {
			add("closing %s is approved and not finished since %s (%s)", r.Sub, stamp(closingWentOn(r)), why)
		}
		if closingDaysLeft(now, r.SeenAt) == 0 {
			add("closing %s is past its 30 days", r.Sub)
		}
	}
	held := 0
	for _, h := range s.list.Unrecorded {
		held += len(h.Whole) + len(h.HalfPurged)
	}
	if held > 0 {
		add("%d numbers are held with no closing", held)
	}
	if s.alertsOff != "" && open+unrecorded > 0 {
		add("a closing is open and its alerts are off: %s", s.alertsOff)
	}
	return out
}
