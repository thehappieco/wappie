package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"whatserver2/internal/membership"
	"whatserver2/internal/store"
)

// whatserverd contract assistants (R4/R5; docs/contract.md, "The
// assistants switch"): the switch of the integrations and mcp sections'
// kinds, which the leader reads from the database, and the operator's view
// of it. Neither calls the platform. --check's assistants findings are
// contract settings status --check's and contract status --check's too.

// contractAssistantsCommand is contract assistants on|off --platform-told
// and status [--check].
func contractAssistantsCommand(args []string, out io.Writer) error {
	if len(args) == 0 {
		return usageError{arg: "contract assistants"}
	}
	verb, rest := args[0], args[1:]
	fs := flag.NewFlagSet("contract assistants "+verb, flag.ContinueOnError)
	var told, check *bool
	switch verb {
	case store.AssistantsOff, store.AssistantsOn:
		told = fs.Bool("platform-told", false, "the platform was told: it reads the integrations and mcp sections' accepts as what Wappie runs")
	case "status":
		check = fs.Bool("check", false, "exit 1 with one line per finding")
	default:
		return usageError{arg: "contract assistants " + strings.Join(args, " ")}
	}
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{arg: "contract assistants " + strings.Join(args, " ")}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	a, closeAll, err := setupCurrent(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	c := store.NewContract(a.pools.API)
	if check != nil {
		return contractAssistantsStatus(ctx, c, *check, out)
	}
	return contractAssistantsMode(ctx, c, verb, *told, out)
}

// contractAssistantsMode turns the assistants switch on or off and says
// what the switch did, or why it refused: either way needs --platform-told
// (exit exitTellPlatform), and a refusal changes nothing.
func contractAssistantsMode(ctx context.Context, c *store.Contract, mode string, told bool, out io.Writer) error {
	change, err := c.SetAssistants(ctx, mode, told)
	switch {
	case errors.Is(err, store.ErrSettingsTellPlatform):
		return exitError{code: exitTellPlatform, err: errors.New("contract assistants: the platform reads the integrations and mcp " +
			"sections' accepts as what Wappie runs: tell it first, then run this again with --platform-told; nothing changed")}
	case err != nil:
		return err
	}
	w := &lines{w: out}
	if !change.Changed {
		w.f("contract assistants: already %s; nothing changed", change.To)
		return w.err
	}
	w.f("contract assistants: %s -> %s", change.From, change.To)
	if change.To == store.AssistantsOn {
		w.f("while settings are on, the console offers the ai.* and mcp.* kinds this binary runs within seconds: " +
			"every integrations and mcp section is due now")
	} else {
		w.f("the console offers no ai.* or mcp.* kind within seconds (one delivered again still runs): " +
			"every integrations and mcp section is due now and goes with accepts []")
	}
	return w.err
}

// contractAssistantsStatus prints the assistants switch's state and, with
// check, its findings, and then returns exit status 1 when there is any.
func contractAssistantsStatus(ctx context.Context, c *store.Contract, check bool, out io.Writer) error {
	st, err := c.SettingsStatus(ctx)
	if err != nil {
		return err
	}
	w := &lines{w: out}
	assistantsLines(w, st)
	if w.err != nil || !check {
		return w.err
	}
	found := assistantsFindings(st)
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

// assistantsLines are the assistants switch's lines of contract assistants
// status, contract settings status and contract status: the switch, its
// sections by state, and the rows delivered again still open.
func assistantsLines(w *lines, st store.ContractSettingsStatus) {
	w.f("assistants: %s", st.State.Assistants)
	for _, section := range store.AssistantsSections {
		rows, accepted, parked, invalid := 0, 0, 0, 0
		for _, sec := range st.Sections {
			if sec.Section != section {
				continue
			}
			rows++
			if sec.OKAt != nil {
				accepted++
			}
			if sec.ParkedAt != nil {
				parked++
			}
			if strings.HasPrefix(sec.Error, localInvalid) {
				invalid++
			}
		}
		sent := "sent"
		if !membership.Renders(section) {
			sent = "not sent by this binary"
		}
		w.f("assistants: %s sections %d (%s; %d accepted, %d parked, %d local_invalid)", section, rows, sent, accepted, parked, invalid)
	}
	w.f("assistants: ai.* and mcp.* commands delivered again and open %d (oldest taken %s)", st.AssistantsAgain,
		ago(st.Now, st.OldestAssistantsAgain))
}

// localInvalid is the class of a section Wappie would not send.
const localInvalid = "local_invalid"

// assistantsFindings are --check's lines of the assistants switch: an ai.*
// or mcp.* row delivered again open over AssistantsAgainCheck (the leader
// runs it within its idle whatever the switch, and 0056's down-step
// refuses while it is open), and, while settings are followed and the
// switch is on, an integrations or mcp section Wappie would not send: a
// switch's result shows only once both sections are accepted at its seq.
// A parked one is the settings part's finding (settingsFindings), as any
// section's.
func assistantsFindings(st store.ContractSettingsStatus) []string {
	var out []string
	if st.AssistantsAgain > 0 && st.OldestAssistantsAgain != nil && st.Now.Sub(*st.OldestAssistantsAgain) > store.AssistantsAgainCheck {
		out = append(out, fmt.Sprintf("%d ai.* and mcp.* commands delivered again are open, the oldest taken over %d minutes ago, at %s: "+
			"the leader runs them whatever the assistants switch, and 0056's down-step refuses while one is open", st.AssistantsAgain,
			int(store.AssistantsAgainCheck/time.Minute), stamp(*st.OldestAssistantsAgain)))
	}
	if !st.State.Following() || st.State.Assistants != store.AssistantsOn {
		return out
	}
	for _, sec := range st.Sections {
		if sec.ParkedAt != nil || sec.Status == "closed" || !strings.HasPrefix(sec.Error, localInvalid) ||
			(sec.Section != store.SectionIntegrations && sec.Section != store.SectionMCP) {
			continue
		}
		out = append(out, fmt.Sprintf("workspace %s's %s section is not sent: Wappie would not send it (%s); "+
			"a switch's result shows only once it is accepted", sec.Workspace, sec.Section, sec.Error))
	}
	return out
}
