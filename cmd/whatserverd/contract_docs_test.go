package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/closingalert"
	"whatserver2/internal/config"
	"whatserver2/internal/holdalert"
	"whatserver2/internal/mailer"
	"whatserver2/internal/membership"
	"whatserver2/internal/membership/membershiptest"
	"whatserver2/internal/numberacts"
	"whatserver2/internal/pg"
	"whatserver2/internal/stepup"
	"whatserver2/internal/store"
)

// The contract's docs (docs/contract.md, docs/contract-events.md, the
// contract section of docs/deployment.md, and what the sign-in, workspace
// and device docs say of it) quote what an operator types, sets and greps
// for, and the codes a client gets: each must still be what the code says,
// as TestDeletionDocsMatchTheCode holds the deletion's.

// docText is a file with every run of white space one space, so a quote a
// Markdown line wraps still matches.
func docText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(strings.Fields(string(b)), " ")
}

// joinedLiterals undoes a Go string literal split by +, so a message the
// code wraps is matched whole.
var joinedLiterals = regexp.MustCompile(`"\s*\+\s*"`)

// contractCode is the non-test Go source the contract's docs quote, white
// space folded and split literals joined.
func contractCode(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	for _, dir := range []string{".", "../../internal/membership", "../../internal/store", "../../internal/authapi",
		"../../internal/wsapi", "../../internal/mcpauth", "../../internal/config", "../../internal/numberacts"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b.WriteString(docText(t, f))
			b.WriteByte(' ')
		}
	}
	return joinedLiterals.ReplaceAllString(b.String(), "")
}

// rawCode is a package's non-test Go source as written, for the patterns
// a line's layout matters to.
func rawCode(t *testing.T, dir string) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f) //nolint:gosec // G304: the package's own sources
		if err != nil {
			t.Fatal(err)
		}
		b.Write(src)
		b.WriteByte('\n')
	}
	return b.String()
}

// funcBody is the body of the function name in src, to its closing brace
// at the start of a line.
func funcBody(t *testing.T, src, name string) string {
	t.Helper()
	_, body, ok := strings.Cut(src, "\nfunc "+name+"(")
	if !ok {
		t.Fatalf("no func %s", name)
	}
	body, _, _ = strings.Cut(body, "\n}\n")
	return body
}

// docSection is a doc's text under heading, to the next heading of its
// level or above, white space folded.
func docSection(t *testing.T, path, heading string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(b), "\n"+heading+"\n")
	if !ok {
		t.Fatalf("%s has no %q", path, heading)
	}
	level := heading[:strings.Index(heading, " ")+1]
	for _, l := range []string{"# ", "## ", "### "} {
		if section, _, _ = strings.Cut(section, "\n"+l); l == level {
			break
		}
	}
	return strings.Join(strings.Fields(section), " ")
}

// backticked is every `quoted` span of text, in order.
var backticked = regexp.MustCompile("`([^`]+)`")

func TestContractDocsMatchTheCode(t *testing.T) {
	code := contractCode(t)
	docs := map[string]string{}
	for _, name := range []string{"contract.md", "contract-events.md", "deployment.md", "platform-sign-in.md", "workspaces.md",
		"accounts-workspaces.md", "devices.md", "item-events.md", "device-personal-transfer.md"} {
		docs[name] = docText(t, "../../docs/"+name)
	}
	docs[".env.example"] = docText(t, "../../.env.example")
	says := func(doc, text string) {
		t.Helper()
		if !strings.Contains(docs[doc], text) {
			t.Errorf("docs/%s does not say %q", doc, text)
		}
	}
	codeSays := func(text string) {
		t.Helper()
		if !strings.Contains(code, text) {
			t.Errorf("the code no longer says %q", text)
		}
	}

	t.Run("log lines", func(t *testing.T) {
		// A doc quotes a line whole, but these, which it quotes as the start
		// of every line that begins with them.
		prefixes := map[string]bool{"contract: workspace kind changed": true}
		// What each doc quotes of the code's log lines and messages.
		for doc, lines := range map[string][]string{
			"contract.md": {
				"contract: the socket failed its peer checks; no request goes to it for a minute",
				"contract: secrets loaded",
				"contract: secrets reload failed; the secrets loaded before stay in use",
				"contract: secrets not loaded; the contract is unavailable",
				"contract: no secret is installed yet; the contract stays unavailable until one is",
				"SIGHUP: nothing to reload, the contract has no transport configured",
				"contract: leading",
				"contract: no longer leading",
				"contract: the leader's lock is lost; stopping",
				"contract: could not publish the loaded secrets; the installer will not see this load",
				"contract: a feed document cannot be read; it is skipped",
				"contract: a new account's document names no personal workspace",
				"contract: held subs still have no document of this generation; their PUTs fail",
				"contract: no feed page for a long time",
				"contract: published_through ahead of the clock; the last trusted one is kept",
				"contract: a document cannot be stored",
				"contract: workspace kind changed",
				"contract: could not read the contract's state",
				"contract: the platform's generation changed: every sub is subscribed again and the feed read from 0",
				"contract: following the token feed",
				"contract: no longer following the token feed",
				"contract: no token feed page for a long time",
				"contract: the token feed says the platform's generation changed: every sub is subscribed again and every feed read from 0",
				"contract: a second reset from the token feed within a minute waits",
				"contract: the token feed was last read over an hour before this leader; token auth holds until it has caught up",
				"contract: a token page took over a second to commit",
				"contract: a token lookup got no answer",
				"contract: the token lookups answer again",
				"contract: the platform answered a token lookup with a record Wappie cannot use; it is asked again later",
				"contract observe: matches",
				"contract observe: differences",
				"contract: sign-in would refuse",
				"freshness: would refuse",
				"freshness: stale at act",
				"transfer: would refuse",
				"contract: a workspace's snapshot is not sent: Wappie would not send it",
				"contract: a workspace's snapshot is parked",
				"contract: snapshot labels",
				"contract: commands refused invalid_command",
				"contract: a command of another generation than its page; refused invalid_command",
				"contract: a command was answered rate_limited after its runs kept failing",
				"contract: results are parked: Wappie would not post them",
				"contract: results are parked: the platform refused them",
				"contract: a workspace's numbers section is not sent: Wappie would not send it",
				"contract: a workspace's numbers section is parked",
				"contract: a workspace's integrations section is not sent: Wappie would not send it",
				"contract: a workspace's integrations section leaves out rows the wire refuses: it goes truncated",
				"contract: a workspace's integrations section is parked",
				"contract: a workspace's mcp section is not sent: Wappie would not send it",
				"contract: a workspace's mcp section leaves out rows the wire refuses: it goes truncated",
				"contract: a workspace's mcp section leaves out who saw a connection with no sub: it goes truncated",
				"contract: a workspace's mcp section is parked",
				"contract: a command taken could not be read; refused invalid_command",
				"contract: a person's document is not sent: Wappie would not send it",
				"contract: a person's notices are left out: the wire refuses them",
				"contract: a person's document is parked",
				"contract: settings started",
				"contract: settings stopped",
				"contract: entitlements started",
				"contract: entitlements stopped",
				"contract: entitlements applied",
				"contract: entitlements would stop",
				"contract: entitlements step would fire",
				"contract: entitlements step frozen",
				"contract: entitlements cap would stop",
				"contract: entitlements cap would lift",
				"contract: entitlements document refused",
				"contract: entitlements acknowledged",
				"contract: entitlements GET failed",
				"contract: entitlements not_found",
				"contract: entitlements foreign document",
				"contract: entitlements mode",
				"contract: entitlements brake",
				"contract: entitlements enforce document held (E0)",
				"contract: no entitlements feed page for a long time",
				"contract: a second reset from the entitlements feed within a minute waits",
				"contract: entitlements acknowledgements fail",
				"contract entitlements: this release observes only (E0); nothing changed",
				"contract: usage started",
				"contract: usage stopped",
				"contract: usage sent",
				"contract: usage refused",
				"contract: usage not measured",
				"contract: usage report late",
				"contract: trial key opened",
				"contract: trial key not used; links go with no code",
				"contract: trial codes suspended; links go with no code",
				"contract: trial codes",
				"contract: trial key created",
				"contract: an item.linked could not be written; the catch-up covers the number",
				"contract: an item.identity_updated could not be written; the catch-up covers the number",
				"contract: codes caught up",
				"contract: an event goes with no code; not sent",
				"contract: link check",
				"contract: link check failed",
				"contract: link would be refused (observe)",
				"settings: off with it",
				"invite: this team's people join through The Happie Co; person invitations are paused here " +
					"until Wappie applies the platform's members (a service invitation still works: -role service)",
				"The Happie Co's console manages this workspace's name, people and invitations; make this change there",
				"invite: people join through The Happie Co's console (a service invitation still works: -role service)",
				"bootstrap: workspaces come from The Happie Co while the contract is at enforce; create it there",
			},
			"contract-events.md": {
				"contract: an event's actor has no platform sub; it is sent with actor null",
				"contract: an event is not sent: Wappie would not send it",
				"contract: an event is parked: the platform refused it",
				"contract: a workspace's events are parked: the platform has not known it for a day",
				"contract: the platform refused a batch of events whole; sending them one by one",
				"contract: events parked for not_found are sent again",
				"contract: events never delivered in their 29 days are parked",
			},
			"item-events.md":              {"contract: events never delivered in their 29 days are parked"},
			"device-personal-transfer.md": {"transfer: would refuse"},
			"platform-sign-in.md": {
				"contract: sign-in would refuse",
				"refused a new account: its personal workspace's id is a workspace here already",
				"could not set up your workspace with The Happie Co; try again in a minute",
				"this account's workspace conflicts with one here; contact support",
			},
			"accounts-workspaces.md": {
				"people join this team through The Happie Co; person invitations are paused here until Wappie applies the platform's members",
				"The Happie Co's console manages this workspace's name, people and invitations; make this change there",
			},
			"deployment.md": {
				"token stop record writable",
				"token stop record not writable",
				"token stop record trim failed",
				"token stop record trimmed",
				"token stop record has unreadable lines",
				"token stop record dropped unreadable lines",
				"no stop record (WS_TOKEN_STOP_RECORD is empty), so a restore of Wappie's database would lose it",
			},
		} {
			for _, line := range lines {
				quoted := `"` + line + `"`
				if prefixes[line] {
					quoted = `"` + line
				}
				if !strings.Contains(code, quoted) {
					t.Errorf("the code no longer says %q", line)
				}
				says(doc, line)
			}
		}
		// And the other way: every contract ERROR the code writes is in the
		// docs, so an operator grepping for the documented ones finds all.
		both := docs["contract.md"] + " " + docs["contract-events.md"]
		lines := regexp.MustCompile(`\.Error\("(contract[^"]*)"`).FindAllStringSubmatch(code, -1)
		if len(lines) < 20 {
			t.Fatalf("only %d contract ERROR lines in the code", len(lines))
		}
		for _, m := range lines {
			documented := strings.Contains(both, m[1])
			for p := range prefixes {
				documented = documented || strings.HasPrefix(m[1], p) && strings.Contains(both, p)
			}
			if !documented {
				t.Errorf("docs/contract.md and docs/contract-events.md do not say the ERROR %q", m[1])
			}
		}
		// And every contract line the docs quote is still the code's, so a
		// line the code no longer writes leaves the docs too.
		quoted := regexp.MustCompile(`"(contract: [^"]+)"`)
		for _, doc := range []string{"contract.md", "contract-events.md", "deployment.md"} {
			for _, m := range quoted.FindAllStringSubmatch(docs[doc], -1) {
				if !strings.Contains(code, m[1]) {
					t.Errorf("docs/%s quotes %q, which the code no longer says", doc, m[1])
				}
			}
		}
		// The start line, as a deploy checks it.
		codeSays(`"contract: mode=%s transport=%s secret=%s"`)
		says("contract.md", "contract: mode=off transport=none secret=missing")
		says("deployment.md", "contract: mode=off transport=none secret=missing")
	})

	t.Run("commands", func(t *testing.T) {
		usage := strings.Join(strings.Fields(commandList), " ")
		for _, c := range []struct{ doc, usage string }{
			{"whatserverd contract check [--other|--only-current|--only-other]", "contract check [--other|--only-current|--only-other]"},
			{"whatserverd contract status [--check]", "status [--check]"},
			{"whatserverd contract diff [--tenant T]", "diff [--tenant T]"},
			{"whatserverd contract mode off|observe", "mode off|observe"},
			{"whatserverd contract mode enforce -digest HEX -by NAME", "mode enforce -digest HEX -by NAME"},
			{"whatserverd contract settings off|read|on [--platform-told]", "settings off|read|on|status"},
			{"whatserverd contract settings status [--check]", "settings off|read|on|status"},
			{"whatserverd contract entitlements off|observe [--platform-told]", "entitlements off|observe|usage|hold|release|status"},
			{"whatserverd contract entitlements usage off|on [--platform-told]", "entitlements off|observe|usage|hold|release|status"},
			{"whatserverd contract entitlements hold|release -workspace <id> [--platform-told]", "entitlements off|observe|usage|hold|release|status"},
			{"whatserverd contract entitlements status [--check]", "entitlements off|observe|usage|hold|release|status"},
			{"whatserverd contract trial-key init", "trial-key init|check --probe|suspend|resume"},
			{"whatserverd contract trial-key check --probe", "trial-key init|check --probe|suspend|resume"},
			{"whatserverd contract trial-key suspend|resume [--platform-told]", "trial-key init|check --probe|suspend|resume"},
			{"whatserverd contract cloud on|off --platform-told", "cloud on|off|status"},
			{"whatserverd contract cloud status [--check]", "cloud on|off|status"},
			{"whatserverd contract assistants on|off --platform-told", "assistants on|off|status"},
			{"whatserverd contract assistants status [--check]", "assistants on|off|status"},
			{"whatserverd contract apply -dry-run [-sub S]", "apply -dry-run [-sub S]"},
			{"whatserverd contract apply -read HEX -by NAME", "apply -read HEX -by NAME"},
			{"whatserverd contract ask [-wait 2m]", "ask [-wait 2m]"},
			{"whatserverd contract holds [-all] [-sub S]", "holds [-all] [-sub S]"},
			{"whatserverd contract closings [-all] [-check-rollback]", "closings [-all] [-check-rollback]"},
			{"whatserverd contract closings show S", "closings show S"},
			{"whatserverd contract closings approve S [-numbers N -by NAME [-now]]", "closings approve S [-numbers N -by NAME [-now]]"},
			{"whatserverd contract closings cancel S -by NAME [-partly]", "closings cancel S -by NAME [-partly]"},
			{"whatserverd contract closings restart S -by NAME", "closings restart S -by NAME"},
			{"whatserverd contract snapshot WORKSPACE", "snapshot WORKSPACE"},
			{"whatserverd contract holds told H -by NAME", "holds told|lift H -by NAME"},
			{"whatserverd contract holds lift H -by NAME", "holds told|lift H -by NAME"},
			{"whatserverd contract holds release H [-unreadable N -by NAME]", "holds release H [-unreadable N -by NAME]"},
			{"whatserverd contract member remove -workspace W (-sub S | -user U) (-dry-run | -by NAME)", "member remove -workspace W -sub S|-user U -dry-run|-by NAME"},
			{"whatserverd contract account lift|adopt -sub S -by NAME", "account lift|adopt -sub S -by NAME"},
			{"whatserverd contract team lift|adopt -workspace W -by NAME", "team lift|adopt -workspace W -by NAME"},
			{"whatserverd contract services end -workspace W -user U [-confirmed -by NAME]", "services end -workspace W -user U [-confirmed -by NAME]"},
			{"whatserverd contract services inviter -workspace W -user U (-sub S | -none) -by NAME", "services inviter -workspace W -user U -sub S|-none -by NAME"},
			{"whatserverd contract tokens on|off|status", "tokens on|off|status"},
			{"whatserverd tokens suspend [-note N] SELECTOR|TOKEN|-", "tokens suspend [-note N] SELECTOR|TOKEN|-"},
			{"whatserverd tokens suspend -replay F", "suspend -replay F"},
			{"whatserverd tokens lift SELECTOR|TOKEN|-", "lift SELECTOR|TOKEN|-"},
			{"whatserverd tokens list", "| list"},
			{"whatserverd tokens retire-keys -dry-run|-apply -confirm N", "retire-keys -dry-run|-apply -confirm N"},
		} {
			says("contract.md", c.doc)
			if !strings.Contains(c.doc, "settings") && !strings.Contains(c.doc, "entitlements") && !strings.Contains(c.doc, "trial-key") &&
				!strings.Contains(c.doc, " cloud ") && !strings.Contains(c.doc, " assistants ") && !strings.Contains(c.doc, "NAME") {
				says("deployment.md", c.doc)
			}
			if !strings.Contains(usage, c.usage) {
				t.Errorf("whatserverd's usage does not show %q", c.usage)
			}
		}
		// The flags, parsed by the commands themselves, which refuse before
		// they open anything: three flags that parse are exclusive, a
		// --tenant that parses is checked, and --check that parses leaves
		// the extra word.
		if err := contractCheck([]string{"--other", "--only-current", "--only-other"}, io.Discard, nil); err == nil ||
			err.Error() != "contract check: --other, --only-current and --only-other are exclusive" {
			t.Errorf("contract check --other --only-current --only-other: %v", err)
		}
		if err := contractDiffCommand([]string{"--tenant", "nope"}, io.Discard); err == nil || err.Error() != "contract diff: --tenant takes a workspace id" {
			t.Errorf("contract diff --tenant nope: %v", err)
		}
		if err := contractStatusCommand([]string{"--check", "extra"}, io.Discard); !errors.As(err, new(usageError)) {
			t.Errorf("contract status --check extra: %v", err)
		}
		if store.ContractOff != "off" || store.ContractObserve != "observe" || store.ContractEnforce != "enforce" {
			t.Errorf("the modes are %q, %q and %q", store.ContractOff, store.ContractObserve, store.ContractEnforce)
		}
		if err := contractModeCommand([]string{"sideways"}, &bytes.Buffer{}); !errors.As(err, new(usageError)) {
			t.Errorf("contract mode sideways: %v", err)
		}
		// Each operator's command is one contract knows.
		for name := range contractOperations {
			if err := contractCommand([]string{name, "extra"}, io.Discard); exitStatus(err) != exitUsage || errors.As(err, new(usageError)) {
				t.Errorf("contract %s extra: %v", name, err)
			}
			says("contract.md", "whatserverd contract "+name)
		}
		if askWait != 2*time.Minute || releaseAnswerWait != 30*time.Second {
			t.Errorf("an ask waits %s, a release %s", askWait, releaseAnswerWait)
		}
		for _, line := range []string{"behind: sub %s answers version %s, stored %s", "waiting: sub %s has not answered", "asked %d, answered %d",
			"generation %s confirmed=%t", "%d people, %d actions, %d held, %d findings", "digest %x"} {
			codeSays(line)
		}
		for _, kind := range []string{store.PlanPersonMissing, store.PlanTeamOwnerless, store.PlanCredentialsUnproven, store.PlanInviterUnknown,
			store.PlanUnlinkedMember, store.PlanHoldOpen, store.PlanKeptService, store.HeldOrphanLastKey, store.ApplyOperatorDisable,
			store.ApplyHoldSavedKeys, store.ApplyClosingEnded} {
			says("contract.md", "`"+kind+"`")
		}
		if store.SettingsOff != "off" || store.SettingsRead != "read" || store.SettingsOn != "on" {
			t.Errorf("the settings modes are %q, %q and %q", store.SettingsOff, store.SettingsRead, store.SettingsOn)
		}
		if err := contractSettingsCommand([]string{"sideways"}, &bytes.Buffer{}); !errors.As(err, new(usageError)) {
			t.Errorf("contract settings sideways: %v", err)
		}
		says("contract.md", fmt.Sprintf("`contract settings: the contract is off; settings follow it`, exit `%d`", exitNotReady))
		codeSays("contract settings: the contract is off; settings follow it")
		says("contract.md", fmt.Sprintf("`--platform-told` (exit `%d` without it, nothing changed; DS16)", exitTellPlatform))
		says("deployment.md", "whatserverd contract settings off --platform-told")
		if err := contractTokensCommand([]string{"sideways"}, &bytes.Buffer{}); !errors.As(err, new(usageError)) {
			t.Errorf("contract tokens sideways: %v", err)
		}
		if store.TokensOn != "on" || store.TokensOff != "off" {
			t.Errorf("the token modes are %q and %q", store.TokensOn, store.TokensOff)
		}
		// What -replay says it left, as the command's section and the
		// restore's runbook quote it.
		for _, left := range []struct{ code, runbook string }{
			{"lines left, no later than what the database holds or with nothing to lift", "those no later than what the database holds or with nothing to lift"},
			{"lines left, no later than the last stop retention let go", "those no later than the last stop retention let go"},
			{"lines over 365 days old left, their stops let go", "those over 365 days old"},
		} {
			codeSays(left.code)
			says("contract.md", left.code)
			says("deployment.md", left.runbook)
		}
		// A lift of a stop lifted already writes no line, as both docs
		// quote, so none says a line carries an earlier lift's time.
		lifted := "the operator's stop was lifted already; nothing changed or recorded"
		codeSays(lifted)
		says("contract.md", lifted)
		says("deployment.md", lifted)
		// What a suspend or a lift says when its write failed after the
		// rename: the line is in the record, its directory maybe not synced.
		for _, recorded := range []string{"the stop is recorded in", "the lift is recorded in", "but a crash of the host could lose its line"} {
			codeSays(recorded)
			says("deployment.md", recorded)
		}
		// What a suspend or a lift says when its write dropped a line that
		// was no stop's record, N its count.
		const dropped = " unreadable lines; run tokens list and suspend again any open stop they may have recorded"
		codeSays(`"dropped %d` + dropped + `"`)
		says("deployment.md", "dropped N"+dropped)
		for name, text := range map[string]string{"contract.md": docs["contract.md"], "deployment.md": docs["deployment.md"], "the code": code} {
			if strings.Contains(text, "first lift's time") {
				t.Errorf("%s says a line carries the first lift's time", name)
			}
		}
		// tokens' flags, parsed before anything opens: each documented one
		// is the command's, and it has no other; a text that is no selector
		// or token is refused without being repeated.
		for _, c := range []struct {
			args  []string
			flags []string
		}{
			{[]string{"suspend", "-h"}, []string{"-note", "-replay"}},
			{[]string{"lift", "-h"}, nil},
		} {
			var stderr bytes.Buffer
			fs := tokensFlagOutput
			tokensFlagOutput = &stderr
			err := tokensCommand(c.args, strings.NewReader(""), io.Discard)
			tokensFlagOutput = fs
			if err == nil || errors.As(err, new(usageError)) {
				t.Errorf("tokens %v: %v", c.args, err)
			}
			var flags []string
			for l := range strings.Lines(stderr.String()) {
				if f, ok := strings.CutPrefix(l, "  -"); ok {
					flags = append(flags, "-"+strings.Fields(f)[0])
				}
			}
			if !slices.Equal(flags, c.flags) {
				t.Errorf("tokens %s's flags: %v, want %v:\n%s", c.args[0], flags, c.flags, stderr.String())
			}
		}
		const secretLike = "thc_0123456789abcdef.not-a-secret"
		if err := tokensCommand([]string{"suspend", secretLike}, strings.NewReader(""), io.Discard); err == nil ||
			strings.Contains(err.Error(), "not-a-secret") || !strings.Contains(err.Error(), "neither a token's selector") {
			t.Errorf("tokens suspend with a text that is no token: %v", err)
		}
		if err := tokensCommand([]string{"list", "extra"}, strings.NewReader(""), io.Discard); !errors.As(err, new(usageError)) {
			t.Errorf("tokens list extra: %v", err)
		}
		if !strings.Contains(usage, "contract-secret seal | promote | unpromote | drop | reset | capabilities") {
			t.Error("whatserverd's usage does not list contract-secret's subcommands")
		}

		// contract-secret, run: each documented subcommand is one it knows,
		// with the flags the docs give it.
		var out, stderr bytes.Buffer
		c := secretCommand{stdin: strings.NewReader(""), stdinTTY: func() bool { return false }, stdout: &out, stderr: &stderr,
			noCore: func() error { return nil }}
		if err := contractSecret([]string{"capabilities"}, c); err != nil || out.String() != "sighup\n" {
			t.Errorf("contract-secret capabilities: %q, %v", out.String(), err)
		}
		says("contract.md", "whatserverd contract-secret capabilities")
		says("contract.md", "prints `sighup`")
		says("deployment.md", "prints `sighup`")
		for _, sub := range []struct {
			name, doc string
			flags     []string
		}{
			{"seal", "whatserverd contract-secret seal --slot current|other --dir D --env-file F", []string{"-slot", "-dir", "-env-file", "-check-kms"}},
			{"seal", "whatserverd contract-secret seal --check-kms --env-file F", nil},
			{"promote", "whatserverd contract-secret promote --dir D", []string{"-dir"}},
			{"unpromote", "whatserverd contract-secret unpromote --dir D", []string{"-dir"}},
			{"drop", "whatserverd contract-secret drop --dir D", []string{"-dir"}},
			{"reset", "whatserverd contract-secret reset --dir D", []string{"-dir"}},
		} {
			says("contract.md", sub.doc)
			stderr.Reset()
			err := contractSecret([]string{sub.name, "-h"}, c)
			if err == nil || errors.As(err, new(usageError)) {
				t.Errorf("contract-secret %s -h: %v", sub.name, err)
			}
			for _, f := range sub.flags {
				if !strings.Contains(stderr.String(), "  "+f+" ") && !strings.Contains(stderr.String(), "  "+f+"\n") {
					t.Errorf("contract-secret %s has no flag %s:\n%s", sub.name, f, stderr.String())
				}
			}
		}
		if err := contractSecret([]string{"rotate"}, c); !errors.As(err, new(usageError)) {
			t.Errorf("contract-secret rotate: %v", err)
		}
		says("contract.md", fmt.Sprintf("An empty stdin exits `%d` (`contract-secret seal: no input`)", exitNoInput))
		codeSays(`"contract-secret seal: no input"`)
		codeSays(`"sealed %s %s\n"`)
		says("contract.md", "prints `sealed <slot> <fingerprint>`")
		codeSays(`"kms: ok"`)
		says("contract.md", "`kms: ok`")
		for _, step := range []string{"describe", "generate", "decrypt"} {
			codeSays(`"kms: ` + step + `: %w"`)
			says("contract.md", "`kms: "+step+"`")
		}
	})

	t.Run("the switch to enforce, and the way back", func(t *testing.T) {
		const heading = "### The switch to enforce, and the way back"
		rows := tableRows(t, "../../docs/contract.md", heading)
		delete(rows, "Reason")
		reasons := map[string]string{store.EnforceMode: "observe", store.EnforceUnconfirmed: "", store.EnforceRoundNotDone: "",
			store.EnforceFeedStale: "10 minutes", store.EnforceFeedError: "", store.EnforceRoundError: "", store.EnforcePersonMissing: "",
			store.EnforcePersonStale: "1 hour", store.EnforcePersonBehind: "", store.EnforceErrorSinceAsk: ""}
		for reason, says := range reasons {
			if row := rows["`"+reason+"`"]; len(row) == 0 || !strings.Contains(row[0], says) {
				t.Errorf("the reasons' table says %q of %s, want %q", row, reason, says)
			}
		}
		if len(rows) != len(reasons) {
			t.Errorf("the reasons' table has %d rows, want %d", len(rows), len(reasons))
		}
		says("contract.md", "without either, or with one that is not a digest, exit `"+fmt.Sprint(exitUsage)+"`")
		says("contract.md", "A refusal exits `"+fmt.Sprint(exitRefused)+"` with nothing changed")
		for _, line := range []string{"contract mode: at enforce, go back to observe first: whatserverd contract mode observe; nothing changed",
			"refusals lift within 5 seconds; nothing more is applied", "busy; try again in a minute",
			"contract mode: busy; run it again; nothing changed",
			"tell the platform: it stops invitations and names each removal, made here by command"} {
			codeSays(line)
			says("contract.md", line)
		}
		const stays = "what enforce already did stays: %d accounts disabled, %d workspaces suspended, %d removals held (whatserverd contract holds)"
		codeSays(stays)
		says("contract.md", strings.ReplaceAll(stays, "%d", "N"))
		says("contract.md", "contract mode: enforce -> observe")
		for _, line := range []string{"whatserverd contract mode enforce -digest HEX -by NAME", "`0 actions, 0 held, 0 findings`",
			"set `WS_CONTRACT_EXPECTED_MODE=enforce`", "Then set `WS_CONTRACT_EXPECTED_MODE=observe`"} {
			says("deployment.md", line)
		}
		says("contract.md", "](#the-switch-to-enforce-and-the-way-back)")
		says("deployment.md", "](contract.md#the-switch-to-enforce-and-the-way-back)")
		says("deployment.md", "](#turning-enforce-on-and-the-way-back)")
	})

	t.Run("contract check's exit codes", func(t *testing.T) {
		rows := tableRows(t, "../../docs/contract.md", "### Checking the secret: contract check")
		for _, c := range []struct {
			code   int
			phrase string
		}{
			{membership.ProbeVerified, "signed answer: generation"},
			{membership.ProbeVerified, "signed refusal: "},
			{membership.ProbeRejected, "unsigned 401: not the platform's secret"},
			{membership.ProbeExcluded, "which this check does not accept"},
			{membership.ProbeNoAnswer, "no answer from the platform"},
			{membership.ProbeNoAnswer, "the platform is busy"},
			{membership.ProbeFailed, "unsigned 404: the platform does not serve this caller: wappie is not mapped (PLATFORM_CONTRACT_APPS), or this process is not the wappie user"},
			{membership.ProbeFailed, "unsigned 401 stale_timestamp: this host's clock and the platform's differ by over a minute"},
		} {
			codeSays(c.phrase)
			row := strings.Join(rows[fmt.Sprintf("`%d`", c.code)], " | ")
			if !strings.Contains(row, c.phrase) {
				t.Errorf("docs/contract.md's row for exit %d does not say %q: %q", c.code, c.phrase, row)
			}
		}
		says("deployment.md", fmt.Sprintf("exits `%d` on a signed answer", membership.ProbeVerified))
		says("deployment.md", fmt.Sprintf("`%d` when the platform refuses the secret, `%d` on an answer signed with the secret it excludes, `%d` with no answer, `%d` otherwise",
			membership.ProbeRejected, membership.ProbeExcluded, membership.ProbeNoAnswer, membership.ProbeFailed))
		for _, flag := range []string{"--other", "--only-current", "--only-other"} {
			says("contract.md", "contract check "+flag)
		}
	})

	t.Run("settings", func(t *testing.T) {
		src := docText(t, "../../internal/config/contract.go")
		setting := regexp.MustCompile(`WS_CONTRACT_[A-Z_]*[A-Z]`)
		known := map[string]bool{}
		for _, m := range regexp.MustCompile(`"(WS_CONTRACT_[A-Z_]*[A-Z])"`).FindAllStringSubmatch(src, -1) {
			known[m[1]] = true
		}
		if len(known) < 8 {
			t.Fatalf("config/contract.go reads only %v", known)
		}
		// A whole name: WS_CONTRACT_SECRET_FILE is not WS_CONTRACT_SECRET.
		for name := range known {
			whole := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`)
			for _, doc := range []string{"contract.md", "deployment.md", ".env.example"} {
				if !whole.MatchString(docs[doc]) {
					t.Errorf("docs/%s does not name %s", doc, name)
				}
			}
		}
		for doc, text := range docs {
			for _, name := range setting.FindAllString(text, -1) {
				if !known[name] {
					t.Errorf("docs/%s names %s, which the configuration does not read", doc, name)
				}
			}
		}
		for _, doc := range []string{"contract.md", "deployment.md", ".env.example"} {
			says(doc, config.DefaultContractLoaded)
			says(doc, "WS_TOKEN_STOP_RECORD")
			says(doc, config.DefaultTokenStopRecord)
		}
	})

	t.Run("codes", func(t *testing.T) {
		for _, c := range []struct {
			status string
			number int
			code   string
			docs   []string
		}{
			{"StatusServiceUnavailable", 503, "platform_unavailable", []string{"platform-sign-in.md"}},
			{"StatusConflict", 409, "workspace_conflict", []string{"platform-sign-in.md"}},
			{"StatusForbidden", 403, "account_disabled", []string{"platform-sign-in.md"}},
			{"StatusConflict", 409, "invitations_paused", []string{"contract.md", "workspaces.md", "accounts-workspaces.md"}},
			{"StatusConflict", 409, "managed_elsewhere", []string{"workspaces.md", "accounts-workspaces.md", "contract.md"}},
			{"StatusForbidden", 403, "owner_only", []string{"workspaces.md"}},
			{"StatusServiceUnavailable", 503, "workspace_busy", []string{"workspaces.md"}},
			{"StatusBadRequest", 400, "bad_request", []string{"workspaces.md"}},
			{"StatusTooManyRequests", 429, "rate_limited", []string{"workspaces.md"}},
		} {
			codeSays(fmt.Sprintf("http.%s, %q", c.status, c.code))
			for _, doc := range c.docs {
				says(doc, fmt.Sprintf("%d %s", c.number, c.code))
			}
		}
		codeSays(`http.StatusForbidden, stepup.Code`)
		if stepup.Code != "step_up_required" {
			t.Errorf("the step-up's code is %q", stepup.Code)
		}
		says("workspaces.md", "403 step_up_required")
		codeSays(`StatusConflict, struct`)
		codeSays(`Code: "last_reader_of_deleted"`)
		says("workspaces.md", "`409 last_reader_of_deleted`")
		codeSays(`http.StatusServiceUnavailable, "memberships_unconfirmed"`)
		codeSays(`"memberships_unconfirmed"`)
		says("contract.md", "`memberships_unconfirmed` (503 over HTTP, with `Retry-After: 60`")
		codeSays(`http.StatusConflict, "memberships_unconfirmed"`)
		says("contract.md", "409 `memberships_unconfirmed`")
		codeSays(`Set("Retry-After", "60")`)
		codeSays(`Set("Retry-After", "2")`)
		says("workspaces.md", "`503 workspace_busy` with `Retry-After: 2`")
		codeSays(`json:"strand_deleted"`)
		codeSays(`Get("strand_deleted")`)
		says("workspaces.md", "`\"strand_deleted\": true`")
		says("workspaces.md", "`?strand_deleted=true`")
		for _, kind := range []string{store.NoticeNumberStranded, store.NoticeNumberMovedOut} {
			says("devices.md", "`"+kind+"`")
		}
	})

	t.Run("findings", func(t *testing.T) {
		for _, f := range []string{
			"a contract ERROR in the last day: ",
			"the feed was last read ",
			"(the platform alerts after 10 minutes)",
			"published_through is ",
			"held subs not followed: their PUTs have failed since ",
			"has no snapshot accepted for over %d minutes (the platform alerts after 90)",
			"is parked since ",
			": its snapshots are not sent",
			"events parked, the last at ",
			"'s events have had no verdict for over %d minutes",
			"events pending for over %d minutes, the oldest written at ",
			"the server's last secret load failed at step ",
			"the server holds current=",
			", the files are current=",
			"a secret is installed but the server has published no load",
			"the server's published secrets cannot be read",
			"contract never observed but a secret is installed",
			"the token feed was last read ",
			"the token feed's published_through is ",
			": tokens' send and manage are refused",
			"token auth holds: no token page with more false has committed since the token mode's switch at ",
			"the token acknowledgement has failed since ",
			"the token usage report has failed since ",
			" tokens unlisted by a reset's pass in the last day: refused here for good",
			" tokens' reading key changed: their new grants are refused",
			" tokens stopped here: a record of theirs could not be applied (apply_failed)",
			" ms to commit at ",
			" (over a second)",
			"finding: ",
			"but the command feed was last read ",
			"(the console shows Wappie down after 2 minutes; the platform alerts after 10)",
			"settings are off, but the platform has watched the command feed since ",
			": it alerts contract_commands_silent",
			"an invalid_command was answered at ",
			"(the platform alerts for 24 hours)",
			"results are parked (rejected invalid_request or local_invalid), the last at ",
			": they are not delivered",
			"results are not delivered, the oldest for over %d minutes, since ",
			"commands have no result, the oldest taken over %d minutes ago, at ",
			"commands are retrying after store errors, the oldest taken at ",
			"a command was answered rate_limited after %d failed runs at ",
			"section accepted for over %d minutes (the console marks it stale after 90)",
			"section is parked since ",
			": it is not sent (",
			": an enforce document held at observe (E0), not yet reported to the platform",
			"a document refused in the last 24 hours",
			"entitlements feed silent for over %d minutes",
			"entitlements acknowledgement over %d minutes old",
			": no document after a GET was due for over %d minutes",
			": freshness over 24 hours",
			"the entitlements part's state could not be read: ",
			": usage refused (invalid_request) since ",
			": usage report late (",
			": no usage report for over 6 h 15 min",
			"trial key does not open (",
			"a key row exists but wappie-api has recorded no open of it",
			"the trial key's state could not be read: ",
			"ai.* and mcp.* commands delivered again are open, the oldest taken over ",
			": the leader runs them whatever the assistants switch, and 0056's down-step refuses while one is open",
			"section is not sent: Wappie would not send it (",
			"; a switch's result shows only once it is accepted",
			", and WS_CONTRACT_EXPECTED_MODE says ",
			"removals held, the oldest since ",
			": whatserverd contract holds",
			"removals held or once held, not told to the platform",
			", older than the stored ",
			"a person holds every key kept service ",
			" keeps: have them open an old message, then contract services end",
			"the memberships' state could not be read: ",
			"documents not applied, the oldest stored ",
			" has a part held since ",
			" is closed at the platform and still open here, since ",
			"the generation was confirmed and its dry run not read: contract apply -dry-run, then -read",
			" has no active owner",
			"people in teams have no platform account",
			"service accounts have no known inviter",
			"closings wait for approval, the first of their 30 days ends ",
			" is not confirmed since ",
			" is approved and not finished since ",
			" is past its 30 days",
			"closings are open and the mode is ",
			" says closed and no closing is recorded",
			" was cancelled and the platform still says closed",
			" is forgotten here and not unsubscribed since ",
			"numbers are held with no closing",
			"a closing is open and its alerts are off: ",
			"the closings could not be read: ",
		} {
			codeSays(f)
			if strings.Contains(f, "%d") {
				// The bound, as --check prints it: from its constant.
				bound := checkEvents
				switch {
				case strings.Contains(f, "snapshot"):
					bound = checkSnapshot
				case strings.Contains(f, "results are not delivered"):
					bound = checkResults
				case strings.Contains(f, "commands have no result"):
					bound = checkTaken
				case strings.Contains(f, "section accepted"):
					bound = checkSection
				case strings.Contains(f, "entitlements feed silent"):
					bound = checkEntSilent
				case strings.Contains(f, "acknowledgement over"):
					bound = checkEntAck
				case strings.Contains(f, "GET was due"):
					bound = checkEntGet
				}
				f = fmt.Sprintf(f, int(bound/time.Minute))
				if strings.Contains(f, "failed runs") {
					f = strings.Replace(f, fmt.Sprint(int(bound/time.Minute)), fmt.Sprint(store.CommandRunTries), 1)
				}
			}
			says("contract.md", strings.TrimSpace(f))
		}
		says("deployment.md", "contract never observed but a secret is installed")
		for _, line := range []string{"applies pending: ", "refused (managed elsewhere)", "workspaces pending: ", "parts held: "} {
			codeSays(line)
			says("contract.md", strings.TrimSuffix(line, ": "))
		}
		says("deployment.md", "`applies pending: 0`")
		for _, class := range []string{store.ContractErrorFeedSilent, store.ContractErrorPublishedAhead, store.ContractErrorDocumentInvalid,
			store.ContractErrorKindChanged, store.ContractErrorAnswerConflict, store.ContractErrorRoundIncomplete, store.ContractErrorSnapshotParked,
			store.ContractErrorSnapshotInvalid, store.ContractErrorEventParked, store.ContractErrorEventsRefused, store.ContractErrorEventActor,
			store.ContractErrorCommandInvalid, store.ContractErrorCommandStuck, store.ContractErrorSectionInvalid,
			store.ContractErrorSectionParked, store.ContractErrorResultParked, store.ContractErrorEntFeedSilent,
			store.ContractErrorEntResetLoop, store.ContractErrorEntAckFailing, store.ContractErrorEntEnforceInE0,
			store.ContractErrorUsageMismatch, store.ContractErrorUsageInvalid, store.ContractErrorTrialKey,
			store.ContractErrorEventRecord, store.ContractErrorApplyFailed, store.ContractErrorClosingContradicted,
			store.ContractErrorClosingRefused, store.ContractErrorClosingLook,
			store.ContractErrorTokenFeedSilent, store.ContractErrorTokenLookupInvalid, store.ContractErrorTokenResetLoop} {
			says("contract.md", "`"+class+"`")
		}
		says("contract-events.md", "`"+store.ContractErrorEventActor+"`")
		says("contract-events.md", "`"+store.ContractErrorEventParked+"`")
	})

	t.Run("the closings", func(t *testing.T) {
		rows := tableRows(t, "../../docs/contract.md", "### Closing an account")
		delete(rows, "State")
		for _, state := range []store.ClosingState{store.ClosingNotRecorded, store.ClosingSeen, store.ClosingWaiting, store.ClosingApproved,
			store.ClosingHeld, store.ClosingCancelled, store.ClosingForgotten, store.ClosingDone} {
			if _, ok := rows["`"+string(state)+"`"]; !ok {
				t.Errorf("docs/contract.md does not say the state %q", state)
			}
			delete(rows, "`"+string(state)+"`")
		}
		for state := range rows {
			t.Errorf("docs/contract.md says a state %s the code has not", state)
		}
		section := docSection(t, "../../docs/contract.md", "### Closing an account")
		for _, b := range []store.ClosingBlocker{store.BlockerNotAllowed, store.BlockerNumbersLeft, store.BlockerLogoutWaits, store.BlockerObjectsLeft,
			store.BlockerFilesLeft, store.BlockerEventsLeft, store.BlockerAssistantsLeft, store.BlockerBillingLive, store.BlockerMoving,
			store.BlockerStillMember, store.BlockerTracesLeft, store.BlockerHoldOpen, store.BlockerPurgesHeld, store.BlockerRefused, store.BlockerLook} {
			if !strings.Contains(section, "`"+string(b)+"`") {
				t.Errorf("docs/contract.md does not say the blocker %q", b)
			}
		}
		for _, line := range []string{"no closing stops a rollback", "on hold: mode ", "no closing", "not confirmed yet", "no fresh answer from the platform",
			"now answers something else", "no longer says closed", "the older release purges", "only the account is left"} {
			codeSays(line)
			if !strings.Contains(section, strings.TrimSpace(line)) {
				t.Errorf("docs/contract.md does not say %q of a closing", line)
			}
		}
		codeSays("no open hold for sub ")
		says("contract.md", "`no open hold for sub S`")
		if store.ClosingWait != 28*24*time.Hour || closingalert.Days != 30*24*time.Hour || store.MaxUnlinkAttempts != 3 {
			t.Errorf("a purge is due after %s of %s, after %d logouts", store.ClosingWait, closingalert.Days, store.MaxUnlinkAttempts)
		}
		says("deployment.md", "`whatserverd contract closings -check-rollback` must exit `0`")
	})

	t.Run("the closing alerts", func(t *testing.T) {
		for _, line := range []string{"contract closing alerts on", "contract closing alerts off", "contract closing alerts: could not read the closings"} {
			codeSays(line)
			says("deployment.md", line)
		}
		says("deployment.md", "`"+closingalert.StateFile+"`")
		section := docSection(t, "../../docs/deployment.md", "### Contract closing alerts")
		for _, kind := range []string{mailer.ClosingAlertWaits, mailer.ClosingAlertLate, mailer.ClosingAlertUnfinished, mailer.ClosingAlertUnconfirmed,
			mailer.ClosingAlertStopped, mailer.ClosingAlertCancelled, mailer.ClosingAlertForgotten, mailer.ClosingAlertEnded} {
			if !strings.Contains(section, "`"+kind+"`") {
				t.Errorf("docs/deployment.md does not say the closing alert %q", kind)
			}
		}
		// The mailer's TestClosingAlertSubjects holds the code to these.
		for _, subject := range []string{"waits for approval, ", "LATE, ", "the 30 days are over", "approved and not finished", "not confirmed", "stopped, the mode is ",
			"cancelled, and the platform still says closed", "forgotten and not unsubscribed"} {
			if !strings.Contains(section, strings.TrimSpace(subject)) {
				t.Errorf("docs/deployment.md does not say the closing alert's subject %q", subject)
			}
		}
	})

	t.Run("the hold alerts", func(t *testing.T) {
		for _, line := range []string{"contract hold alerts on", "contract hold alerts off", "contract hold alerts: could not read the holds"} {
			codeSays(line)
			says("deployment.md", line)
		}
		says("deployment.md", "`"+holdalert.StateFile+"`")
		for reason := range mailer.HoldAlertReasons {
			says("deployment.md", "`"+reason+"`")
		}
		says("deployment.md", "`kind="+mailer.HoldAlertOpen+"|"+mailer.HoldAlertReminder+"|"+mailer.HoldAlertClosed+"`")
	})

	t.Run("the members list's override fields", func(t *testing.T) {
		// docs/workspaces.md names each field by the JSON name a console
		// reads, and names no other: the store's tags, both ways.
		section := docSection(t, "../../docs/workspaces.md", "### The strand override")
		tag := func(typ reflect.Type, field string) string {
			t.Helper()
			f, ok := typ.FieldByName(field)
			if !ok {
				t.Fatalf("%s has no field %s", typ, field)
			}
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			return name
		}
		member := reflect.TypeFor[store.Member]()
		fields := map[string]bool{}
		for _, f := range []string{"LastKeyHolderOfDeleted", "LastKeyHolderOfDeletedAny", "StrandOverride"} {
			fields[tag(member, f)] = true
		}
		ref := reflect.TypeFor[store.DeletedNumberRef]()
		for i := range ref.NumField() {
			fields[tag(ref, ref.Field(i).Name)] = true
		}
		named := map[string]bool{}
		for _, m := range backticked.FindAllStringSubmatch(section, -1) {
			name, _, _ := strings.Cut(m[1], ": ")
			named[name] = true
			if strings.HasPrefix(name, "last_key_holder") || name == "strand_override" {
				if !fields[name] {
					t.Errorf("docs/workspaces.md's strand override names %q, which the members list does not send", name)
				}
			}
		}
		for name := range fields {
			if !named[name] {
				t.Errorf("docs/workspaces.md's strand override does not name the members list's %q", name)
			}
		}
	})

	t.Run("words", func(t *testing.T) {
		for _, kind := range []string{store.DiffPersonalMismatch, store.DiffLocalOnly, store.DiffNoSub, store.DiffPlatformOnly, store.DiffRole,
			store.DiffAccountStatus, store.DiffMembershipStatus, store.DiffTeamClosed, store.DiffName, store.DiffSessionsWouldEnd,
			store.DiffCredentialsWouldStop, store.DiffUnnamedTenant} {
			says("contract.md", "| `"+kind+"` |")
		}
		snapshots := docSection(t, "../../docs/contract.md", "## Access snapshots")
		for _, word := range []string{store.SnapshotActive, store.SnapshotSyncPaused, store.SnapshotDeleted, store.SnapshotByPerson,
			store.SnapshotNeedsReauth, store.SnapshotQuota, store.SnapshotError, store.PauseByPerson} {
			if !strings.Contains(snapshots, "`"+word+"`") {
				t.Errorf("docs/contract.md's Access snapshots do not say %q", word)
			}
		}

		// The acts, by the names the hooks log: each one the code gives a
		// hook is in the Act table, and each the table names is the code's.
		// A console kind the executor gates is named by the kit's constant,
		// so it is the code's when the executor gives it a hook.
		executor := executorActs(t)
		inTable := map[string]bool{}
		for key := range tableRows(t, "../../docs/contract.md", "## Freshness") {
			for _, m := range backticked.FindAllStringSubmatch(key, -1) {
				if !strings.HasPrefix(m[1], "Require") {
					inTable[m[1]] = true
					if !slices.Contains(executor, m[1]) {
						codeSays(`"` + m[1] + `"`)
					}
				}
			}
		}
		for _, act := range gatedActs(t) {
			if !inTable[act] {
				t.Errorf("docs/contract.md's Act table does not name %q, which the code gives a hook", act)
			}
		}
		// The verdicts' reasons, which an operator greps the WARNs for: each
		// the code's, and the docs' two lists exactly those.
		for _, w := range []string{"no_sub", "unverified", "unavailable", "throttled", "not_stored", "no_confirmed_backup",
			"no_document", "not_a_member"} {
			codeSays(`"` + w + `"`)
		}
		for _, c := range []string{`"account_" + st.Status`, `"refused:" + RefusalCode(err)`, `"role_" + w.Role`, `fmt.Sprintf("owners_%d", n)`} {
			codeSays(c)
		}
		says("contract.md", "reason: `no_sub`, `account_"+kc.AccountDisabled+"`, `account_"+kc.AccountClosed+"`, `not_a_member`, "+
			"`refused:<code>`, `unverified`, `unavailable`, `throttled`, `not_stored`, or `no_confirmed_backup` with each holder's)")
		says("contract.md", `"transfer: would refuse" (`+"`no_document`, `not_a_member`, `role_<role>`, `owners_<n>`)")
		codeSays(`"contract: sign-in would refuse", "sub", sub, "reason", "stale"`)
		says("contract.md", "`account_"+kc.AccountDisabled+"`, `account_"+kc.AccountClosed+"` or `stale`), and the sign-in goes on")

		// A failed secret load's classes: every one the code gives is in the
		// docs' list, and the list holds no other but its example of KMS's
		// own codes.
		classes := map[string]bool{"AccessDeniedException": true}
		for _, src := range []string{funcBody(t, rawCode(t, "../../internal/membership"), "ErrorClass"),
			funcBody(t, rawCode(t, "."), "kmsErrorClass")} {
			for _, m := range regexp.MustCompile(`return "([a-z_]+)"`).FindAllStringSubmatch(src, -1) {
				if m[1] != "none" {
					classes[m[1]] = true
				}
			}
		}
		_, list, _ := strings.Cut(docs["contract.md"], "and a closed class (")
		list, _, _ = strings.Cut(list, "), never the error's text")
		listed := map[string]bool{}
		for _, m := range backticked.FindAllStringSubmatch(list, -1) {
			listed[m[1]] = true
			if !classes[m[1]] {
				t.Errorf("docs/contract.md lists the class %q, which the code never gives", m[1])
			}
		}
		for c := range classes {
			if !listed[c] {
				t.Errorf("docs/contract.md does not list the class %q", c)
			}
		}
		for _, word := range []string{store.PauseByPerson, store.PauseForMove, store.PauseForDeletion} {
			says("devices.md", "`"+word+"`")
		}
		for _, ty := range []string{kc.EventDeleted, kc.EventRecovered, kc.EventSyncPaused, kc.EventPurged, kc.EventMovedOut, kc.EventStranded} {
			says("contract-events.md", "`"+ty+"`")
		}
		says("contract-events.md", "`to`: `"+kc.MovedToPersonal+"`")
		for _, code := range []string{store.EventParkedInvalid, store.EventParkedNotFound, store.EventParkedLocalInvalid,
			store.EventParkedConflict, store.EventParkedExpired} {
			says("contract-events.md", "`"+code+"`")
			says("item-events.md", "`"+code+"`")
		}
		for _, outcome := range []string{store.ContractEventAccepted, store.ContractEventDuplicate, "coalesced", "not_sent"} {
			says("contract-events.md", "`"+outcome+"`")
			says("item-events.md", "`"+outcome+"`")
		}
		ctx := membership.SealContext
		says("contract.md", fmt.Sprintf("`service=%s`, `env=%s`, `purpose=%s`, `ref=%s`", ctx.Service, ctx.Env, ctx.Purpose, ctx.Ref))
		for _, name := range []string{membership.SecretFileName, membership.SecretOtherFileName, membership.SecretStateFileName} {
			says("contract.md", "`"+name+"`")
		}
		for _, state := range []membership.SealState{membership.StateSteady, membership.StateNext, membership.StatePromoted} {
			says("contract.md", "`"+string(state)+"`")
		}
		says("contract.md", "(`"+membership.SwapPromoting+"` or `"+membership.SwapUnpromoting+"`, and the fingerprint of the file the swap makes current)")
		for _, step := range []string{membership.StepKMS, membership.StepOpen, membership.StepCheck, membership.StepMissing} {
			says("contract.md", "`"+step+"`")
		}
		if membership.LockName != "contract" {
			t.Errorf("the leader's lock is %q", membership.LockName)
		}
		says("contract.md", "the advisory lock `"+membership.LockName+"`")
		for _, limit := range []string{
			fmt.Sprintf("At most %d items, %d people on an item, %d tokens on an item", kc.MaxItems, kc.MaxPeople, kc.MaxItemTokens),
		} {
			says("contract.md", limit)
		}
		says("contract-events.md", fmt.Sprintf("at most %d events", kc.MaxEvents))
		says("contract-events.md", fmt.Sprintf("Above %d readers, `readers` is null", kc.MaxReaders))
	})

	t.Run("the 0051 down-step", func(t *testing.T) {
		sql := docText(t, "../../internal/migrate/sql/0051_contract_membership.sql")
		for _, msg := range []string{
			"the contract is on: run whatserverd contract mode off first",
			"a migration after 0051 is applied; run its down-step first",
		} {
			if !strings.Contains(sql, msg) {
				t.Errorf("0051's down-step no longer says %q", msg)
			}
			says("deployment.md", msg)
		}
		notice := "dropping % stranded rows, % owners'' notices, % unsent events, % home-taken security events"
		if !strings.Contains(sql, notice) {
			t.Errorf("0051's down-step no longer says %q", notice)
		}
		says("deployment.md", strings.ReplaceAll(strings.ReplaceAll(notice, "%", "N"), "''", "'"))
		says("deployment.md", "`migration51_sha256`")
		says("deployment.md", "`0051_contract_membership.sql`")
		if !strings.Contains(sql, "It runs first: 0051 down, then 0050 down") {
			t.Error("0051's header no longer says it comes down before 0050")
		}
		says("deployment.md", "It comes before 0050's down-step, whose guard refuses while 51 is applied")
	})

	t.Run("the 0052 down-step", func(t *testing.T) {
		sql := docText(t, "../../internal/migrate/sql/0052_contract_settings.sql")
		for _, msg := range []string{
			"settings are on: run whatserverd contract settings off first",
			"a migration after 0052 is applied; run its down-step first",
		} {
			if !strings.Contains(sql, msg) {
				t.Errorf("0052's down-step no longer says %q", msg)
			}
			says("deployment.md", msg)
		}
		notice := "dropping % ledger rows (% without a result, % results not delivered), % sections, % persons " +
			"(% signed out everywhere), % invalid-command security events"
		if !strings.Contains(sql, notice) {
			t.Errorf("0052's down-step no longer says %q", notice)
		}
		says("deployment.md", strings.ReplaceAll(notice, "%", "N"))
		says("deployment.md", "`migration52_sha256`")
		says("deployment.md", "`0052_contract_settings.sql`")
		if !strings.Contains(sql, "It runs first: 0052 down, then 0051 down") {
			t.Error("0052's header no longer says it comes down before 0051")
		}
		says("deployment.md", "It comes before 0051's down-step, whose guard refuses while 52 is applied")
	})

	t.Run("the 0053 down-step", func(t *testing.T) {
		sql := docText(t, "../../internal/migrate/sql/0053_contract_entitlements.sql")
		for _, msg := range []string{
			"entitlements are on: run whatserverd contract entitlements off first",
			"usage is on: run whatserverd contract entitlements usage off first",
			"a migration after 0053 is applied; run its down-step first",
		} {
			if !strings.Contains(sql, msg) {
				t.Errorf("0053's down-step no longer says %q", msg)
			}
			says("deployment.md", msg)
		}
		notice := "dropping % documents (% applied), % refusals owed, % brakes, % usage seqs, % usage reports"
		if !strings.Contains(sql, notice) {
			t.Errorf("0053's down-step no longer says %q", notice)
		}
		says("deployment.md", strings.ReplaceAll(notice, "%", "N"))
		says("deployment.md", "`migration53_sha256`")
		says("deployment.md", "`0053_contract_entitlements.sql`")
		if !strings.Contains(sql, "It runs first: 0053 down, then 0052 down") {
			t.Error("0053's header no longer says it comes down before 0052")
		}
		says("deployment.md", "It comes before 0052's down-step, whose guard refuses while 53 is applied")
	})

	t.Run("the 0054 down-step", func(t *testing.T) {
		sql := docText(t, "../../internal/migrate/sql/0054_trial_codes.sql")
		for _, msg := range []string{
			"entitlements are on: run whatserverd contract entitlements off first",
			"trial codes are on: run whatserverd contract trial-key suspend first",
			"item.linked or item.identity_updated events are still owed: let the leader send them first",
			"a migration after 0054 is applied; run its down-step first",
		} {
			if !strings.Contains(sql, msg) {
				t.Errorf("0054's down-step no longer says %q", msg)
			}
			says("deployment.md", msg)
		}
		notice := "dropping % linked and identity_updated rows, % placed numbers, % link checks; the trial key is kept"
		if !strings.Contains(sql, notice) {
			t.Errorf("0054's down-step no longer says %q", notice)
		}
		says("deployment.md", strings.ReplaceAll(notice, "%", "N"))
		says("deployment.md", "`migration54_sha256`")
		says("deployment.md", "`0054_trial_codes.sql`")
		if !strings.Contains(sql, "It runs first: 0054 down, then 0053 down") {
			t.Error("0054's header no longer says it comes down before 0053")
		}
		says("deployment.md", "It comes before 0053's down-step, whose guard refuses while 54 is applied")
	})

	t.Run("the 0055 down-step", func(t *testing.T) {
		sql := docText(t, "../../internal/migrate/sql/0055_contract_cloud.sql")
		for _, msg := range []string{
			"Wappie Cloud is on: run whatserverd contract cloud off first",
			"Wappie Cloud beat within the last 120 seconds: stop wappie-billing first",
			"a wappie-cloud command delivered again is still open: let Wappie Cloud answer it first",
			"a migration after 0055 is applied; run its down-step first",
		} {
			if !strings.Contains(sql, msg) {
				t.Errorf("0055's down-step no longer says %q", msg)
			}
			says("deployment.md", msg)
		}
		notice := "dropping % installations sections, % Wappie Cloud documents, % claims"
		if !strings.Contains(sql, notice) {
			t.Errorf("0055's down-step no longer says %q", notice)
		}
		says("deployment.md", strings.ReplaceAll(notice, "%", "N"))
		says("deployment.md", "`migration55_sha256`")
		says("deployment.md", "`0055_contract_cloud.sql`")
		says("deployment.md", "whatserverd contract cloud off --platform-told")
		if !strings.Contains(sql, "It runs first: 0055 down, then 0054 down") {
			t.Error("0055's header no longer says it comes down before 0054")
		}
		says("deployment.md", "It comes before 0054's down-step, whose guard refuses while 55 is applied")
		says("contract.md", "[Rolling back below 0055](deployment.md#rolling-back-below-0055)")
		// The switch's refusal, as contract.md quotes its exit.
		codeSays("contract cloud: the platform reads the installations section's accepts as what Wappie runs")
		says("contract.md", fmt.Sprintf("Both ways need `--platform-told` (exit `%d` without it, nothing changed)", exitTellPlatform))
		if store.CloudOff != "off" || store.CloudOn != "on" {
			t.Errorf("the Cloud modes are %q and %q", store.CloudOff, store.CloudOn)
		}
	})

	t.Run("the 0056 down-step", func(t *testing.T) {
		sql := docText(t, "../../internal/migrate/sql/0056_contract_assistants.sql")
		for _, msg := range []string{
			"the assistants switch is on: run whatserverd contract assistants off first",
			"an ai.* or mcp.* command delivered again is still open: let the leader answer it first",
			"a migration after 0056 is applied; run its down-step first",
		} {
			if !strings.Contains(sql, msg) {
				t.Errorf("0056's down-step no longer says %q", msg)
			}
			says("deployment.md", msg)
		}
		notice := "dropping % integrations sections, % mcp sections"
		if !strings.Contains(sql, notice) {
			t.Errorf("0056's down-step no longer says %q", notice)
		}
		says("deployment.md", strings.ReplaceAll(notice, "%", "N"))
		says("deployment.md", "`migration56_sha256`")
		says("deployment.md", "`0056_contract_assistants.sql`")
		says("deployment.md", "whatserverd contract assistants off --platform-told")
		if !strings.Contains(sql, "It runs first: 0056 down, then 0055 down") {
			t.Error("0056's header no longer says it comes down before 0055")
		}
		says("deployment.md", "It comes before 0055's down-step, whose guard refuses while 56 is applied")
		says("deployment.md", "[Rolling back below 0056](#rolling-back-below-0056)")
		says("contract.md", "[Rolling back below 0056](deployment.md#rolling-back-below-0056)")
		// The switch's refusal, as contract.md quotes it with its exit.
		codeSays("contract assistants: the platform reads the integrations and mcp sections' accepts as what Wappie runs")
		says("contract.md", "`contract assistants: the platform reads the integrations and mcp sections' accepts as what Wappie runs`, "+
			fmt.Sprintf("exit `%d` without it, nothing changed", exitTellPlatform))
		if store.AssistantsOff != "off" || store.AssistantsOn != "on" {
			t.Errorf("the assistants switch's values are %q and %q", store.AssistantsOff, store.AssistantsOn)
		}
		// The tags 0056's triggers send are the ones the leader takes.
		for _, tag := range []string{"'ai:'", "'mcp:'", "'ai+:'", "'mcp+:'"} {
			if !strings.Contains(sql, tag) {
				t.Errorf("0056 no longer sends the tag %s", tag)
			}
		}
	})

	t.Run("the 0057 down-step", func(t *testing.T) {
		sql := docText(t, "../../internal/migrate/sql/0057_contract_enforce.sql")
		for _, msg := range []string{
			"a migration after 0057 is applied; run its down-step first",
			"the contract is at enforce: run whatserverd contract mode observe first",
			"a removal is held: release or lift every hold first (whatserverd contract holds)",
			"an account is suspended by a document: lift it or mark it as the operator''s first",
			"a team is suspended by a document: lift it or mark it as the operator''s first",
			"a confirmed closing is under way: finish or cancel it first",
			"a command is between its judgement and its finish: let the leader answer it first",
		} {
			if !strings.Contains(sql, msg) {
				t.Errorf("0057's down-step no longer says %q", msg)
			}
			says("deployment.md", strings.ReplaceAll(msg, "''", "'"))
		}
		notice := "dropping % closed holds, % closing records, % kept services, % service inviters, % operator acts, " +
			"% person notices, % app notices, % transfer records with no actor; % numbers paused for no reader become a person''s pause"
		if !strings.Contains(sql, notice) {
			t.Errorf("0057's down-step no longer says %q", notice)
		}
		says("deployment.md", strings.ReplaceAll(strings.ReplaceAll(notice, "%", "N"), "''", "'"))
		says("deployment.md", "`migration57_sha256`")
		says("deployment.md", "`0057_contract_enforce.sql`")
		if !strings.Contains(sql, "It runs first: 0057 down, then 0056 down") {
			t.Error("0057's header no longer says it comes down before 0056")
		}
		says("deployment.md", "It comes before 0056's down-step, whose guard refuses while 57 is applied")
		says("deployment.md", "[Rolling back below 0057](#rolling-back-below-0057)")
		says("contract.md", "[Rolling back below 0057](deployment.md#rolling-back-below-0057)")
	})

	t.Run("the 0058 down-step", func(t *testing.T) {
		sql := docText(t, "../../internal/migrate/sql/0058_recovery_notice.sql")
		for _, msg := range []string{
			"a migration after 0058 is applied; run its down-step first",
			"the recovery notice is on: run whatserverd contract recovery-notice off first",
			"dropping the mark of % documents not yet sent again without the recovery notice",
		} {
			if !strings.Contains(sql, msg) {
				t.Errorf("0058's down-step no longer says %q", msg)
			}
			says("deployment.md", strings.ReplaceAll(msg, "%", "N"))
		}
		if !strings.Contains(sql, "It runs first: 0058 down, then 0057 down") {
			t.Error("0058's header no longer says it comes down before 0057")
		}
		says("deployment.md", "`migration58_sha256`")
		says("deployment.md", "`0058_recovery_notice.sql`")
		says("deployment.md", "It comes before 0057's down-step, whose guard refuses while 58 is applied")
		says("deployment.md", "[Rolling back below 0058](#rolling-back-below-0058)")
		// The commands that clear what 0057's down-step refuses for need 58.
		if !strings.Contains(sql, "So to go below 57 too, clear before this one everything") {
			t.Error("0058's header no longer says to clear what stops 0057's down-step first")
		}
		if section := docSection(t, "../../docs/deployment.md", "### Rolling back below 0058"); !strings.Contains(section, "So do step 1 before any down-step, 0061's, 0060's and 0059's included") ||
			!strings.Contains(section, "first clear then, with the newest migration still applied, everything") ||
			!strings.Contains(section, "run `whatserverd tenants` of this release, which applies again every migration taken down and changes nothing else") {
			t.Error("the way back below 0058 no longer says what to clear first, or the way out")
		}
		if section := docSection(t, "../../docs/deployment.md", "### Rolling back below 0057"); !strings.Contains(section, "Before the first down-step (0061's, 0060's, 0059's or 0058's, the newest applied), since no `contract` command works after it") {
			t.Error("the way back below 0057 no longer says that its commands come before the first down-step")
		}
		says("contract.md", "[Rolling back below 0058](deployment.md#rolling-back-below-0058)")
	})

	t.Run("the 0059 down-step", func(t *testing.T) {
		sql := docText(t, "../../internal/migrate/sql/0059_identity_trims.sql")
		const msg = "a migration after 0059 is applied; run its down-step first"
		if !strings.Contains(sql, msg) {
			t.Errorf("0059's down-step no longer says %q", msg)
		}
		says("deployment.md", msg)
		if !strings.Contains(sql, "It runs first: 0059 down, then 0058 down") {
			t.Error("0059's header no longer says it comes down before 0058")
		}
		if section := docSection(t, "../../docs/deployment.md", "### Rolling back below 0059"); !strings.Contains(section, "It comes before 0058's down-step, whose guard refuses while 59 is applied") ||
			!strings.Contains(section, "first clear, before any down-step (with the newest migration still applied), everything 0058's and 0057's down-steps refuse for") {
			t.Error("the way back below 0059 no longer says what comes after it, or what to clear before")
		}
		says("deployment.md", "`migration59_sha256`")
		says("deployment.md", "`0059_identity_trims.sql`")
		says("deployment.md", "[Rolling back below 0059](#rolling-back-below-0059)")
		says("platform-sign-in.md", "[Rolling back below 0059](deployment.md#rolling-back-below-0059)")
	})

	t.Run("the 0060 down-step", func(t *testing.T) {
		sql := docText(t, "../../internal/migrate/sql/0060_no_place.sql")
		const msg = "a migration after 0060 is applied; run its down-step first"
		if !strings.Contains(sql, msg) || !strings.Contains(sql, "numbers waiting for a place become a person''s pause") {
			t.Errorf("0060's down-step no longer says %q, or how many numbers it changes", msg)
		}
		says("deployment.md", msg)
		says("deployment.md", "numbers waiting for a place become a person's pause")
		if !strings.Contains(sql, "It runs first: 0060 down, then 0059 down") {
			t.Error("0060's header no longer says it comes down before 0059")
		}
		if !strings.Contains(sql, "So to go below 58 too, clear -- before this one everything 0058's and 0057's down-steps refuse for") {
			t.Error("0060's header no longer says to clear what stops 0058's and 0057's down-steps first")
		}
		if section := docSection(t, "../../docs/deployment.md", "### Rolling back below 0060"); !strings.Contains(section, "It comes before 0059's down-step, whose guard refuses while 60 is applied") ||
			!strings.Contains(section, "`contract` commands refuse a schema at 59") ||
			!strings.Contains(section, "first clear, with the newest migration still applied, everything 0058's and 0057's down-steps refuse for") {
			t.Error("the way back below 0060 no longer says what comes after it, or what to clear before")
		}
		says("deployment.md", "`migration60_sha256`")
		says("deployment.md", "`0060_no_place.sql`")
		says("deployment.md", "[Rolling back below 0060](#rolling-back-below-0060)")
		says("contract.md", "#### A number that waits for a place")
		says("contract.md", "[waiting](devices.md#a-number-that-waits-for-a-place)")
	})

	t.Run("the 0061 down-step", func(t *testing.T) {
		sql := docText(t, "../../internal/migrate/sql/0061_contract_tokens.sql")
		for _, msg := range []string{
			"a migration after 0061 is applied; run its down-step first",
			"tokens are on: run whatserverd contract tokens off first",
			"dropping % tokens, % token identities with % grants, % local stops (re-apply them after a re-upgrade), " +
				"% retirement rows; % keys revoked by the retirement stay revoked",
		} {
			if !strings.Contains(sql, msg) {
				t.Errorf("0061's down-step no longer says %q", msg)
			}
			says("deployment.md", strings.ReplaceAll(msg, "%", "N"))
		}
		if !strings.Contains(sql, "first: 0061 down, then 0060 down") {
			t.Error("0061's header no longer says it comes down before 0060")
		}
		if section := docSection(t, "../../docs/deployment.md", "### Rolling back below 0061"); !strings.Contains(section, "It comes before 0060's down-step, whose guard refuses while 61 is applied") ||
			!strings.Contains(section, "first clear, with 0061 still applied, everything 0058's and 0057's down-steps refuse for") {
			t.Error("the way back below 0061 no longer says what comes after it, or what to clear before")
		}
		says("deployment.md", "`migration61_sha256`")
		says("deployment.md", "`0061_contract_tokens.sql`")
		says("deployment.md", "[Rolling back below 0061](#rolling-back-below-0061)")
	})

	t.Run("the recovery notice", func(t *testing.T) {
		for _, line := range []string{"done: the platform holds no document with the notice",
			"not yet: the platform must not go back below its release that reads the notice",
			"documents the platform may hold with the notice: "} {
			if !strings.Contains(docText(t, "contract_recovery_notice.go"), line) {
				t.Errorf("contract recovery-notice no longer says %q", line)
			}
			says("contract.md", line)
		}
		says("contract.md", "whatserverd contract recovery-notice on|off [-all]|status|closed -sub S")
		says("contract.md", "do not trust `done` until `off -all` was run")
		says("contract.md", "[Restoring with the contract](deployment.md#restoring-with-the-contract)")
		says("deployment.md", "before the server starts: 1. `whatserverd contract recovery-notice off -all`")
		says("deployment.md", "Turn it on again only if it was on before the restore and the platform's release still reads the notice")
	})

	t.Run("the event example", func(t *testing.T) {
		golden, err := os.ReadFile("../../internal/membership/testdata/events/deleted.json")
		if err != nil {
			t.Fatal(err)
		}
		doc, err := os.ReadFile("../../docs/contract-events.md")
		if err != nil {
			t.Fatal(err)
		}
		_, after, ok := strings.Cut(string(doc), "```json\n")
		block, _, closed := strings.Cut(after, "```")
		if !ok || !closed {
			t.Fatal("docs/contract-events.md has no JSON example")
		}
		if strings.TrimSpace(block) != strings.TrimSpace(string(golden)) {
			t.Errorf("docs/contract-events.md's example is not the renderer's golden deleted.json:\n%s", block)
		}
	})

	t.Run("timings", func(t *testing.T) {
		rows := tableRows(t, "../../docs/contract.md", "## Timings")
		ours := map[string]string{
			"fresh":                   spoken(store.FreshFor),
			"backup fresh":            spoken(store.BackupFreshFor),
			"clock skew":              spoken(store.ContractClockSkew),
			"orphan":                  spoken(membership.OrphanAfter),
			"heartbeat":               spoken(pg.HoldHeartbeat),
			"long-poll":               spoken(time.Duration(kc.MaxWait) * time.Second),
			"call timeout":            spoken(kc.CallTimeout),
			"feed grace":              spoken(kc.FeedGrace),
			"snapshot not found":      spoken(store.SnapshotNotFoundFor),
			"event not found":         spoken(store.ContractEventNotFoundFor),
			"event expiry":            spoken(store.ContractEventExpiry),
			"check feed":              spoken(checkFeedRead),
			"check snapshot":          spoken(checkSnapshot),
			"check published":         spoken(checkPublished),
			"check errors":            spoken(checkErrors),
			"check round":             spoken(checkRound),
			"check parked":            spoken(checkParked),
			"check events":            spoken(checkEvents),
			"section not found":       spoken(store.SectionNotFoundFor),
			"run backoff":             spoken(store.CommandRunBackoffMin) + " to " + spoken(store.CommandRunBackoffMax),
			"ledger":                  spoken(store.CommandRetention),
			"check apply":             spoken(checkApply),
			"closing late":            spoken(closingalert.UnfinishedAfter),
			"check closing":           spoken(checkClosing),
			"check cancelled":         spoken(checkCancelled),
			"check forgotten":         spoken(checkForgotten),
			"check commands":          spoken(checkCommands),
			"check results":           spoken(checkResults),
			"check taken":             spoken(checkTaken),
			"check section":           spoken(checkSection),
			"person not found":        spoken(store.PersonNotFoundFor),
			"resume repair":           spoken(store.ResumeRepairAfter),
			"check person":            spoken(checkPerson),
			"start bound":             spoken(numberacts.StartBound),
			"failed start wait":       spoken(numberacts.FailedStartWait),
			"check entitlements feed": spoken(checkEntSilent),
			"check acknowledgement":   spoken(checkEntAck),
			"check GET":               spoken(checkEntGet),
			"check freshness":         spoken(checkEntFresh),
			"check usage":             spoken(checkUsage),
			"usage kept":              spoken(store.UsageKeep),
			"cloud fresh":             spoken(store.CloudFreshFor),
			"check cloud again":       spoken(store.CloudAgainCheck),
			"check assistants again":  spoken(store.AssistantsAgainCheck),
			"integrations ended":      spoken(store.IntegrationsEndedFor),
			"connections ended":       spoken(store.MCPEndedFor),
			"activity window":         spoken(store.MCPActivityFor),
			"check token feed":        spoken(checkTokenFeed),
			"check token published":   spoken(checkTokenPublished),
			"check token held":        spoken(checkTokenHeld),
			"check token acks":        spoken(checkTokenAcks),
			"check token usage":       spoken(checkTokenUsage),
			"check token commit":      spoken(checkTokenCommit),
			"stop record lock":        spoken(tokenStopLockWait),
		}
		// The rows the membership package checks (TestContractTimingsMatchTheDocs,
		// which lists these as checked here), and wsapi's and mcpauth's.
		elsewhere := []string{"call bound", "mode cache", "stale retry", "shared GET", "pace", "sweep", "round", "leader retry", "apply every", "apply late", "orphan sweep", "peer checks",
			"closings every", "closing ask", "closing step ask", "closing ask backoff", "closing end", "closing files",
			"feed backoff", "feed silent", "warn", "round failing", "debounce", "snapshot", "snapshot backoff", "labels",
			"event backoff", "event scan", "load retry", "load retry for", "load retry late", "hot path", "hot path bound",
			"command long-poll", "command backoff", "reset floor", "section debounce", "connection debounce", "section",
			"section backoff", "pairing look", "results backoff", "settings idle", "ledger trim", "behind retry",
			"relink window", "relink session", "QR ahead", "pairing hold",
			"entitlements long-poll", "entitlements backoff", "entitlements silent", "ack every", "ack at least", "ack failing",
			"GET backoff", "GET pace", "timeline look", "cap look", "entitlements idle",
			"usage look", "usage floor", "usage coalesce", "usage backoff", "usage invalid", "usage crossing", "usage after",
			"trial retry", "trial poll", "trial error", "catch-up daily", "catch-up pace", "link GET wait", "move check", "link fresh",
			"cloud look", "cloud wait",
			"token long-poll", "token backoff", "token stale start", "token commit", "judge", "token ack spacing", "token ack every", "token ack backoff",
			"token usage", "lookup", "lookup retry", "lookup backoff"}

		for name, want := range ours {
			if got := rows[name]; len(got) == 0 || got[0] != want {
				t.Errorf("docs/contract.md's timing %q is %q, the code's is %q", name, got, want)
			}
		}
		for name := range rows {
			if _, mine := ours[name]; name != "Timing" && !mine && !slices.Contains(elsewhere, name) {
				t.Errorf("docs/contract.md's timing %q is checked by no test", name)
			}
		}
	})

	t.Run("the flags kinds in the executor's order", func(t *testing.T) {
		// Step 6 of the order says how the flags kinds differ from the
		// rest, and the acts still do so: a raise answers a deleted number
		// state_changed, while a drop and a remove run on it and never
		// answer state_changed (DS19, DS21).
		_, step, _ := strings.Cut(docSection(t, "../../docs/contract.md", "### The kinds"), "6. then the kind")
		step, _, _ = strings.Cut(step, "| Kind |")
		for _, s := range []string{
			"`" + kc.OpItemFlagsRaise + "` answers a deleted number of the workspace `" + kc.CodeStateChanged + "`",
			"`" + kc.OpItemFlagsDrop + "` and `" + kc.OpItemAccessRemove + "` run on a deleted number of the workspace",
			"never compare `params.before` with the stored flags",
			"answer `ran` for a person with no membership row, after the roles",
		} {
			if !strings.Contains(step, s) {
				t.Errorf("docs/contract.md's step 6 of the kinds does not say %q", s)
			}
		}
		src := rawCode(t, "../../internal/store")
		raise := funcBody(t, src, "(c *Contract) RunFlagsRaise")
		if !regexp.MustCompile(`case deleted:\s+return refusedWith\(kc\.CodeStateChanged\)`).MatchString(raise) {
			t.Error("RunFlagsRaise no longer answers a deleted number state_changed")
		}
		tighten := funcBody(t, src, "(c *Contract) tightenFlags")
		if strings.Contains(tighten, "case deleted") || strings.Contains(tighten, "CodeStateChanged") {
			t.Error("tightenFlags no longer runs on a deleted number, or answers state_changed")
		}
	})
}

// tableRows reads the tables under heading in a Markdown file, to the next
// heading: each row's first cell, its other cells. A row's first cell is
// unique there.
func tableRows(t *testing.T, path, heading string) map[string][]string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(b), "\n"+heading+"\n")
	if !ok {
		t.Fatalf("%s has no %q", path, heading)
	}
	rows := map[string][]string{}
	for _, line := range strings.Split(section, "\n") {
		if strings.HasPrefix(line, "#") {
			break
		}
		cells := strings.Split(line, "|")
		if len(cells) < 4 || strings.HasPrefix(strings.TrimSpace(cells[1]), "---") {
			continue
		}
		key := strings.TrimSpace(cells[1])
		if _, twice := rows[key]; twice {
			t.Fatalf("%s's table under %q has %q twice", path, heading, key)
		}
		var rest []string
		for _, c := range cells[2 : len(cells)-1] {
			rest = append(rest, strings.TrimSpace(c))
		}
		rows[key] = rest
	}
	return rows
}

// spoken is a duration as the docs write it: "1 hour", "55 minutes",
// "29 days", "100 milliseconds".
var spoken = membershiptest.Spoken

func TestSpoken(t *testing.T) {
	got := []string{spoken(time.Hour), spoken(55 * time.Minute), spoken(29 * 24 * time.Hour), spoken(24 * time.Hour),
		spoken(100 * time.Millisecond), spoken(time.Second), spoken(90 * time.Second)}
	want := []string{"1 hour", "55 minutes", "29 days", "24 hours", "100 milliseconds", "1 second", "90 seconds"}
	if !slices.Equal(got, want) {
		t.Errorf("spoken: %q", got)
	}
}

// gatedActs are the acts the code gives the freshness hooks by name: the
// socket's frames (wsapi's fresh, widening and freshBackups), the act
// constants of mcpauth and authapi, and the mover's.
func gatedActs(t *testing.T) []string {
	t.Helper()
	ws := rawCode(t, "../../internal/wsapi")
	frames := map[string]string{}
	for _, m := range regexp.MustCompile(`\b(Type\w+)\s*=\s*"([^"]+)"`).FindAllStringSubmatch(ws, -1) {
		frames[m[1]] = m[2]
	}
	var acts []string
	for _, m := range regexp.MustCompile(`s\.(?:fresh|widening|freshBackups)\(ctx, [\w.]+, (Type\w+)`).FindAllStringSubmatch(ws, -1) {
		act, ok := frames[m[1]]
		if !ok {
			t.Fatalf("wsapi gives a hook %s, which names no frame", m[1])
		}
		acts = append(acts, act)
	}
	for _, dir := range []string{"../../internal/mcpauth", "../../internal/authapi"} {
		for _, m := range regexp.MustCompile(`\bact[A-Z]\w*\s*=\s*"([^"]+)"`).FindAllStringSubmatch(rawCode(t, dir), -1) {
			acts = append(acts, m[1])
		}
	}
	acts = append(acts, membership.ActTransfer)
	acts = append(acts, executorActs(t)...)
	if len(acts) < 23 {
		t.Fatalf("only %d gated acts found: %q", len(acts), acts)
	}
	return acts
}

// F5 and E4 of decision 0056's review: rolling back below 0061, or
// changing WS_TOKEN_STOP_RECORD, leaves the stop record with nothing that
// trims it, so both the down-step's header and docs/deployment.md say to
// trim it by hand or delete it once no re-upgrade will replay it; and the
// record's copy rules and a host's loss are said beside the ledger's.
func TestDocsSayRollingBackBelow0061(t *testing.T) {
	section := docSection(t, "../../docs/deployment.md", "### Rolling back below 0061")
	for _, s := range []string{
		"migration61_sha256",
		"An older binary knows nothing of the stop record (`WS_TOKEN_STOP_RECORD`), so nothing trims it any more.",
		"Trim it by hand, dropping each line whose `at` is over 365 days old, or delete it, and its copies, once no re-upgrade will replay it.",
	} {
		if !strings.Contains(section, s) {
			t.Errorf("docs/deployment.md's rolling back below 0061 does not say %q", s)
		}
	}
	deployment := docText(t, "../../docs/deployment.md")
	for _, s := range []string{
		"Change or blank `WS_TOKEN_STOP_RECORD` and nothing trims the old file any more",
		"It goes off host with every off-host copy of the database, and at least daily, as the ledger does.",
		"If the host is lost, a stop or lift made after the newest off-host copy of the record is lost with everything else made after it, and has to be made again",
		"A stop here is a stopgap: once the platform answers, have the token revoked in the console.",
		"Record a stop the file lacks by running `tokens suspend` again with the same `-note`",
	} {
		if !strings.Contains(deployment, s) {
			t.Errorf("docs/deployment.md does not say %q", s)
		}
	}
	sql, err := os.ReadFile("../../internal/migrate/sql/0061_contract_tokens.sql")
	if err != nil {
		t.Fatal(err)
	}
	// Its comments as prose: no "--" between the words of two lines.
	header := strings.Join(strings.Fields(strings.ReplaceAll(string(sql), "\n--", "\n")), " ")
	for _, s := range []string{
		"Rolling back below 0061 leaves the stop record (WS_TOKEN_STOP_RECORD) with nothing that trims it",
		"or delete it once no re-upgrade will replay it",
		"when WS_TOKEN_STOP_RECORD is changed or blanked",
	} {
		if !strings.Contains(header, s) {
			t.Errorf("0061's header does not say %q", s)
		}
	}
}

// executorActs are the console kinds the executor's R4 gives a hook
// (settingsWork.fresh), by the kit's names: the kinds its cases name. Each
// hook there is given the command's kind as its act.
func executorActs(t *testing.T) []string {
	t.Helper()
	_, body, ok := strings.Cut(rawCode(t, "../../internal/membership"), "\nfunc (sw *settingsWork) fresh(")
	if !ok {
		t.Fatal("no settingsWork.fresh")
	}
	body, _, _ = strings.Cut(body, "\n}\n")
	for _, m := range regexp.MustCompile(`\.Require\w+\(ctx, ([\w.]+),`).FindAllStringSubmatch(body, -1) {
		if m[1] != "cmd.Kind" {
			t.Fatalf("settingsWork.fresh gives a hook the act %s, not the command's kind", m[1])
		}
	}
	var acts []string
	for _, c := range regexp.MustCompile(`\bcase ([^:]+):`).FindAllStringSubmatch(body, -1) {
		for _, m := range regexp.MustCompile(`\bkc\.(\w+)`).FindAllStringSubmatch(c[1], -1) {
			kind, ok := wappieKinds[m[1]]
			if !ok {
				t.Fatalf("settingsWork.fresh gates kc.%s, which is not one of Wappie's kinds", m[1])
			}
			acts = append(acts, kind)
		}
	}
	if len(acts) < 5 {
		t.Fatalf("only %d acts the executor gates found: %q", len(acts), acts)
	}
	return acts
}

// wappieKinds are Wappie's command kinds by their constants' names in the
// kit, for the checks that read the executor's source.
var wappieKinds = map[string]string{
	"OpItemRename": kc.OpItemRename, "OpItemSyncStop": kc.OpItemSyncStop, "OpItemSyncResume": kc.OpItemSyncResume,
	"OpItemSyncNow": kc.OpItemSyncNow, "OpItemFlagsRaise": kc.OpItemFlagsRaise, "OpItemFlagsDrop": kc.OpItemFlagsDrop,
	"OpItemAccessRemove": kc.OpItemAccessRemove, "OpItemRegistrationDelete": kc.OpItemRegistrationDelete,
	"OpItemMoveOut": kc.OpItemMoveOut, "OpAIProviderKeyDelete": kc.OpAIProviderKeyDelete,
	"OpAIIntegrationNarrow": kc.OpAIIntegrationNarrow, "OpAIIntegrationRevoke": kc.OpAIIntegrationRevoke,
	"OpMCPConnectionRevoke": kc.OpMCPConnectionRevoke, "OpMCPConnectionSeen": kc.OpMCPConnectionSeen,
	"OpMCPSendPause": kc.OpMCPSendPause, "OpMCPSendResume": kc.OpMCPSendResume, "OpMCPSwitchOn": kc.OpMCPSwitchOn,
	"OpMCPSwitchOff": kc.OpMCPSwitchOff, "OpMCPLegacyTokenRevoke": kc.OpMCPLegacyTokenRevoke,
	"OpInstallationAdd": kc.OpInstallationAdd, "OpInstallationRename": kc.OpInstallationRename,
	"OpLicenceRelease": kc.OpLicenceRelease, "OpPersonSignOutEverywhere": kc.OpPersonSignOutEverywhere,
	"OpPersonNoticesDismiss": kc.OpPersonNoticesDismiss, "OpItemRelink": kc.OpItemRelink,
}

// TestWappieKindsAreTheKits holds wappieKinds to the kit's list, so a kind
// the executor gates is never missed for want of a name.
func TestWappieKindsAreTheKits(t *testing.T) {
	var kit, ours []string
	for _, k := range kc.CommandKinds(membership.App) {
		kit = append(kit, k.Kind)
	}
	for _, k := range wappieKinds {
		ours = append(ours, k)
	}
	slices.Sort(kit)
	slices.Sort(ours)
	if !slices.Equal(kit, ours) {
		t.Errorf("wappieKinds: %q, the kit's: %q", ours, kit)
	}
}
