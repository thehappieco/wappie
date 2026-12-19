package membership

import (
	"slices"
	"testing"

	"github.com/google/uuid"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/store"
)

// The assistants' share of the leader (R4/R5, migration 0056): what R0
// lets run under the switch, and which sections each source of notices
// makes due (the plan's 5.1).

// TestAcceptsUnderTheSwitch: off, the integrations and mcp sections accept
// nothing whatever the mode, never null; on, what the mode allows; the
// other sections never read the switch; a row delivered again runs as the
// mode alone allows.
func TestAcceptsUnderTheSwitch(t *testing.T) {
	for _, section := range []string{kc.SectionIntegrations, kc.SectionMCP} {
		for _, mode := range []string{store.SettingsRead, store.SettingsOn} {
			if got := acceptsUnder(mode, store.AssistantsOff, section); got == nil || len(got) != 0 {
				t.Errorf("%s in %s, the switch off: %v", section, mode, got)
			}
			if got := acceptsUnder(mode, "", section); got == nil || len(got) != 0 {
				t.Errorf("%s in %s, the switch unread: %v", section, mode, got)
			}
			if got, want := acceptsUnder(mode, store.AssistantsOn, section), accepts(mode, section); !slices.Equal(got, want) || got == nil {
				t.Errorf("%s in %s, the switch on: %v, want %v", section, mode, got, want)
			}
			if got, want := runsNow(mode, store.AssistantsOff, section, true), accepts(mode, section); !slices.Equal(got, want) || got == nil {
				t.Errorf("%s in %s delivered again, the switch off: %v, want %v", section, mode, got, want)
			}
		}
	}
	for _, assistants := range []string{store.AssistantsOff, store.AssistantsOn} {
		if got := runsNow(store.SettingsOn, assistants, kc.SectionNumbers, false); !slices.Contains(got, kc.OpItemRename) {
			t.Errorf("numbers with the switch %s: %v", assistants, got)
		}
		if got := runsNow(store.SettingsRead, assistants, kc.SectionNumbers, true); len(got) != 0 {
			t.Errorf("numbers in read delivered again with the switch %s: %v", assistants, got)
		}
	}
	if !assistantSection(kc.SectionIntegrations) || !assistantSection(kc.SectionMCP) || assistantSection(kc.SectionNumbers) ||
		assistantSection(kc.SectionInstallations) {
		t.Error("the switch's sections")
	}
	if kc.SectionIntegrations != store.SectionIntegrations || kc.SectionMCP != store.SectionMCP {
		t.Error("the store's section names are not the kit's")
	}
	if !Renders(kc.SectionNumbers) || !Renders(kc.SectionInstallations) || !Renders(kc.SectionMCP) || !Renders(kc.SectionIntegrations) ||
		Renders(kc.SectionPerson) {
		t.Error("the sections this binary sends")
	}
	// The integrations section's kinds: the three AI kinds, in on with the
	// switch on, and nothing else.
	want := []string{kc.OpAIProviderKeyDelete, kc.OpAIIntegrationNarrow, kc.OpAIIntegrationRevoke}
	if got := acceptsUnder(store.SettingsOn, store.AssistantsOn, kc.SectionIntegrations); !slices.Equal(got, want) {
		t.Errorf("integrations in on, the switch on: %v, want %v", got, want)
	}
	for _, kind := range want {
		k, ok := kc.CommandKindOf(App, kind)
		if !ok || k.Section != kc.SectionIntegrations || !k.Tightening {
			t.Errorf("the kit's %s: %+v %v", kind, k, ok)
		}
	}
}

// TestSettingsWorkAssistants: the switch reads off before the watcher's
// first read, and a value this binary does not know reads as off; with
// the loops stopped a change touches no database.
func TestSettingsWorkAssistants(t *testing.T) {
	sw := &settingsWork{}
	if got := sw.assistants(); got != store.AssistantsOff {
		t.Fatalf("before the first read: %q", got)
	}
	sw.setAssistants(t.Context(), store.AssistantsOn)
	if got := sw.assistants(); got != store.AssistantsOn {
		t.Fatalf("after on: %q", got)
	}
	sw.setAssistants(t.Context(), "read")
	if got := sw.assistants(); got != store.AssistantsOff {
		t.Fatalf("after a value it does not know: %q", got)
	}
}

// dirtOf is take's statement for group and slow, or false.
func dirtOf(dirts []sectionDirt, group string, slow bool) (sectionDirt, bool) {
	for _, d := range dirts {
		if !d.all && d.group == group && d.slow == slow {
			return d, true
		}
	}
	return sectionDirt{}, false
}

// TestSectionNoticesPerSource: each source dirties its own group (0051's
// and 0052's ids and "c:" the numbers and installations sections, "ai:"
// and "ai+:" the integrations section, "mcp:" and "mcp+:" the mcp
// section), the counters' and flips' at the connection debounce, a
// workspace in both sets of a group once at the shorter; only 0051's and
// 0052's ids and "all" reach the persons' documents; "all" every section;
// give puts back what take returned; a payload this binary does not know
// is dropped.
func TestSectionNoticesPerSource(t *testing.T) {
	n := newSectionNotices()
	a, b, c, d := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, p := range []string{
		a.String(), "c:" + a.String(), "c:" + b.String(),
		"ai:" + c.String(), "ai+:" + c.String(), "ai+:" + d.String(),
		"mcp+:" + a.String(), "mcp:" + d.String(),
		"ai:not-an-id", "x:" + a.String(), "i:" + a.String(),
	} {
		n.notice(p)
	}
	select {
	case <-n.wake:
	default:
		t.Fatal("no wake")
	}
	dirts := n.take()
	want := []struct {
		group string
		slow  bool
		ids   []uuid.UUID
	}{
		{groupNumbers, false, []uuid.UUID{a}},
		{groupNumbers, true, []uuid.UUID{b}},
		{groupIntegrations, false, []uuid.UUID{c}},
		{groupIntegrations, true, []uuid.UUID{d}},
		{groupMCP, false, []uuid.UUID{d}},
		{groupMCP, true, []uuid.UUID{a}},
	}
	if len(dirts) != len(want) {
		t.Fatalf("take: %+v", dirts)
	}
	for _, w := range want {
		got, ok := dirtOf(dirts, w.group, w.slow)
		if !ok || !slices.Equal(got.ids, w.ids) || got.all {
			t.Errorf("%s slow %v: %+v, want %v", w.group, w.slow, got, w.ids)
		}
	}
	for _, d := range dirts {
		if !slices.Equal(d.sections(), noticeGroups[d.group]) {
			t.Errorf("%s's sections: %v", d.group, d.sections())
		}
	}
	if got := noticeGroups[groupNumbers]; !slices.Equal(got, []string{store.SectionInstallations, store.SectionNumbers}) {
		t.Errorf("the numbers group: %v", got)
	}
	if got := noticeGroups[groupMCP]; !slices.Equal(got, []string{store.SectionMCP}) {
		t.Errorf("the mcp group: %v", got)
	}
	if got := noticeGroups[groupIntegrations]; !slices.Equal(got, []string{store.SectionIntegrations}) {
		t.Errorf("the integrations group: %v", got)
	}
	users, workspaces, all := n.takePersons()
	if len(users) != 0 || !slices.Equal(workspaces, []uuid.UUID{a}) || all {
		t.Fatalf("the persons': %v %v %v", users, workspaces, all)
	}
	if again := n.take(); len(again) != 0 {
		t.Fatalf("take again: %+v", again)
	}

	// Given back, taken again as it was.
	n.give(dirts)
	if again := n.take(); len(again) != len(dirts) {
		t.Fatalf("after give: %+v", again)
	}

	// "all": every section of every workspace, and every person.
	n.dirty("all")
	n.notice("mcp:" + b.String())
	dirts = n.take()
	if len(dirts) != 2 || !dirts[0].all || dirts[0].sections() != nil {
		t.Fatalf("all: %+v", dirts)
	}
	if got, ok := dirtOf(dirts, groupMCP, false); !ok || !slices.Equal(got.ids, []uuid.UUID{b}) {
		t.Fatalf("mcp beside all: %+v", dirts)
	}
	if _, _, all := n.takePersons(); !all {
		t.Fatal("all did not reach the persons'")
	}
	n.give(dirts)
	if again := n.take(); len(again) != 2 || !again[0].all {
		t.Fatalf("all given back: %+v", again)
	}

	// The tags 0056's triggers send are the ones taken.
	for _, tag := range []string{integrationsTag, mcpTag, integrationsCounterTag, mcpCounterTag} {
		found := false
		for _, nt := range noticeTags {
			found = found || nt.tag == tag
		}
		if !found {
			t.Errorf("the tag %q is not taken", tag)
		}
	}
}
