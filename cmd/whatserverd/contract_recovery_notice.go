package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"slices"

	"github.com/google/uuid"

	"whatserver2/internal/store"
)

// whatserverd contract recovery-notice (DS64): the switch of the recovery's
// notice in the person's document, which a platform release before kit
// v0.13.0 refuses whole. It needs the database alone; the running server
// sends the documents.

// recoveryNoticeArgs is contract recovery-notice on|off [-all]|status|
// closed -sub S.
func recoveryNoticeArgs(args []string) (contractRun, error) {
	name := "recovery-notice"
	verbs := []string{store.RecoveryNoticeOn, store.RecoveryNoticeOff, "status", "closed"}
	if len(args) == 0 || !slices.Contains(verbs, args[0]) {
		return nil, badArgs(name, "on, off, status or closed is needed")
	}
	verb := args[0]
	name += " " + verb
	all, sub := new(bool), new(uuid.UUID)
	if err := operatorArgs(name, args[1:], func(fs *flag.FlagSet) {
		switch verb {
		case store.RecoveryNoticeOff:
			all = fs.Bool("all", false, "after a restore: take every document as one the platform may hold with the notice")
		case "closed":
			sub = idFlag(fs, "sub", "the closed account the platform holds no document with the notice of")
		}
	}); err != nil {
		return nil, err
	}
	switch verb {
	case "status":
		return bounded(recoveryNoticeStatus), nil
	case "closed":
		if *sub == uuid.Nil {
			return nil, badArgs(name, "-sub is needed")
		}
		return bounded(func(ctx context.Context, c *store.Contract, out io.Writer) error {
			if err := c.ClosedRecoveryNotice(ctx, *sub); err != nil {
				return refusal(name, err, nil)
			}
			w := &lines{w: out}
			w.f("contract recovery-notice: sub %s is no longer listed", *sub)
			if w.err != nil {
				return w.err
			}
			return recoveryNoticeStatus(ctx, c, out)
		}), nil
	}
	return bounded(func(ctx context.Context, c *store.Contract, out io.Writer) error {
		return turnRecoveryNotice(ctx, c, verb, *all, out)
	}), nil
}

// turnRecoveryNotice turns the switch and says how many documents are due,
// then what status says.
func turnRecoveryNotice(ctx context.Context, c *store.Contract, mode string, all bool, out io.Writer) error {
	var change store.RecoveryNoticeChange
	var err error
	if all {
		change, err = c.RecoveryNoticeOffAll(ctx)
	} else {
		change, err = c.SetRecoveryNotice(ctx, mode)
	}
	if err != nil {
		return err
	}
	w := &lines{w: out}
	if change.Changed() {
		w.f("contract recovery-notice: %s -> %s", change.From, change.To)
	} else {
		w.f("contract recovery-notice: already %s", change.To)
	}
	with := "with the notice"
	if mode == store.RecoveryNoticeOff {
		with = "without the notice"
	}
	w.f("documents due now, to be sent again %s: %d", with, change.Due)
	if w.err != nil {
		return w.err
	}
	return recoveryNoticeStatus(ctx, c, out)
}

// recoveryNoticeStatus prints the switch, how many people have the notice
// unseen, and the documents the platform may still hold with it. Off with
// none left is what the platform waits for before it rolls back: off, that
// is the last line.
func recoveryNoticeStatus(ctx context.Context, c *store.Contract, out io.Writer) error {
	st, err := c.RecoveryNoticeStatus(ctx)
	if err != nil {
		return err
	}
	w := &lines{w: out}
	since := "never turned"
	if st.ChangedAt != nil {
		since = "since " + stamp(*st.ChangedAt)
	}
	w.f("recovery notice: %s (%s)", st.Mode, since)
	w.f("people with a notice not seen: %d", st.Unseen)
	w.f("documents the platform may hold with the notice: %d", len(st.Carrying))
	off := st.Mode == store.RecoveryNoticeOff
	for _, d := range st.Carrying {
		if off {
			w.f("  sub %s: %s", d.Sub, carryingState(d))
		}
	}
	if !st.Following {
		w.f("settings are off: no document is sent until whatserverd contract settings read or on")
	}
	switch {
	case off && len(st.Carrying) == 0:
		w.f("done: the platform holds no document with the notice")
	case off:
		w.f("not yet: the platform must not go back below its release that reads the notice")
	}
	return w.err
}

// carryingState is why a document was not yet sent again without the notice.
func carryingState(d store.RecoveryNoticeDocument) string {
	switch {
	case d.Closed:
		return "the account is closed or not followed; Wappie sends it no document; ask the platform, then recovery-notice closed -sub S"
	case d.ParkedAt != nil:
		return fmt.Sprintf("parked since %s (%s); turn it off again for one more try", stamp(*d.ParkedAt), d.Error)
	case d.Error != "":
		return fmt.Sprintf("due %s, %d tries, the last %s", stamp(d.DueAt), d.Tries, d.Error)
	}
	return "due " + stamp(d.DueAt)
}
