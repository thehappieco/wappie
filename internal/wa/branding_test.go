package wa

import (
	"os"
	"os/exec"
	"sync"
	"testing"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waCompanionReg"
	"go.mau.fi/whatsmeow/proto/waWa6"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/store/sqlstore"
	"go.mau.fi/whatsmeow/types"
	waLog "go.mau.fi/whatsmeow/util/log"
	"google.golang.org/protobuf/proto"
)

// The brand is process-wide. Run the cases in separate processes to exercise
// that contract without changing globals under other tests.
func TestLinkedDeviceBrandingPayload(t *testing.T) {
	configured, ok := os.LookupEnv("WAPPIE_TEST_LINKED_DEVICE_NAME")
	if !ok {
		for name, value := range map[string]string{"default": "", "explicit": "wappie"} {
			t.Run(name, func(t *testing.T) {
				cmd := exec.Command(os.Args[0], "-test.run=^TestLinkedDeviceBrandingPayload$")
				cmd.Env = append(os.Environ(), "WAPPIE_TEST_LINKED_DEVICE_NAME="+value)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("branding process: %v\n%s", err, out)
				}
			})
		}
		return
	}

	const name = "wappie"
	base := proto.Clone(store.BaseClientPayload)
	upstream := proto.Clone(store.DeviceProps).(*waCompanionReg.DeviceProps)
	if upstream.GetPlatformType() != waCompanionReg.DeviceProps_UNKNOWN || upstream.GetRequireFullSync() {
		t.Fatalf("upstream defaults moved; recheck the branding: %v", upstream)
	}
	// Only the name and the platform type that makes the phone show it differ
	// from upstream. The history-sync request stays exactly as before.
	wantProps := proto.Clone(upstream).(*waCompanionReg.DeviceProps)
	wantProps.Os = proto.String(name)
	wantProps.PlatformType = waCompanionReg.DeviceProps_DESKTOP.Enum()
	container := &sqlstore.Container{}
	for _, bad := range []string{"whatsmeow", "whappie", "whappie cloud", "wappie cloud"} {
		if _, err := NewRegistry(RegistryConfig{Container: container, LinkedDeviceName: bad}); err == nil {
			t.Fatalf("accepted an unsupported brand %q", bad)
		}
	}
	if !proto.Equal(store.DeviceProps, upstream) {
		t.Fatal("a rejected brand changed the device properties")
	}
	registry, err := NewRegistry(RegistryConfig{Container: container, LinkedDeviceName: configured})
	if err != nil {
		t.Fatal(err)
	}

	// Both QR and code flows send the registration payload during Connect.
	// Keep code pairing's validated Browser (OS) descriptor separate from branding.
	for _, method := range []PairMethod{PairByQR, PairByCode} {
		opts := PairOptions{Method: method, Phone: "5511999999999"}
		if err := opts.Validate(); err != nil {
			t.Fatal(err)
		}
		if opts.DisplayName != "Chrome (Linux)" {
			t.Fatalf("changed code pairing descriptor: %q", opts.DisplayName)
		}
		client := whatsmeow.NewClient(registry.cfg.Container.NewDevice(), waLog.Noop)
		payload := client.Store.GetClientPayload()
		var props waCompanionReg.DeviceProps
		if err := proto.Unmarshal(payload.GetDevicePairingData().GetDeviceProps(), &props); err != nil {
			t.Fatal(err)
		}
		if !proto.Equal(&props, wantProps) {
			t.Fatalf("registration properties = %v, want %v", &props, wantProps)
		}
		if client.GetClientPayload != nil {
			t.Fatal("branding must preserve the upstream WhatsApp handshake")
		}
	}

	// The QR string's client suffix stays "9" (other web client), the value
	// the UNKNOWN type produced through the WEB user agent before the branding.
	// It is fixed on every client the registry builds rather than left to
	// whatsmeow's mapping of the registered platform type.
	if store.BaseClientPayload.GetUserAgent().GetPlatform() != waWa6.ClientPayload_UserAgent_WEB {
		t.Fatalf("upstream user agent platform moved: %v", store.BaseClientPayload.GetUserAgent().GetPlatform())
	}
	for kind, c := range map[string]Client{
		"pairing": registry.newPairingClient(registry.cfg.Container.NewDevice(), "pair"),
		"session": registry.newClient(registry.cfg.Container.NewDevice(), "client"),
	} {
		wc, ok := c.(*whatsmeow.Client)
		if !ok {
			t.Fatalf("%s client is %T", kind, c)
		}
		if wc.QRClientType != "9" { // whatsmeow.PairClientOtherWebClient
			t.Fatalf("%s client QR suffix = %q, want 9", kind, wc.QRClientType)
		}
	}
	if !proto.Equal(base, store.BaseClientPayload) {
		t.Fatal("branding changed the protocol user agent or version")
	}

	// Repeated initialization must not write globals while another client builds
	// its payload. A second, different installation brand must fail unchanged.
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if _, err := NewRegistry(RegistryConfig{Container: container, LinkedDeviceName: name}); err != nil {
				t.Error(err)
			}
			_ = container.NewDevice().GetClientPayload()
		})
	}
	wg.Wait()
	if _, err := NewRegistry(RegistryConfig{Container: container, LinkedDeviceName: "whappie cloud"}); err == nil {
		t.Fatal("a live process accepted a conflicting installation brand")
	}
	if !proto.Equal(store.DeviceProps, wantProps) {
		t.Fatal("conflicting initialization changed the active brand")
	}
	if !proto.Equal(store.DeviceProps.GetHistorySyncConfig(), upstream.GetHistorySyncConfig()) ||
		store.DeviceProps.GetRequireFullSync() != upstream.GetRequireFullSync() {
		t.Fatal("branding changed the history-sync request")
	}

	// Existing sessions retain their identity. Upstream login does not resend
	// DeviceProps, so reconnecting cannot be advertised as renaming old links.
	device := container.NewDevice()
	jid := types.NewADJID("5511999999999", 0, 2)
	device.ID = &jid
	payload := device.GetClientPayload()
	if payload.GetDevicePairingData() != nil || payload.GetUsername() != jid.UserInt() || !payload.GetPassive() {
		t.Fatal("branding changed the existing-session login")
	}
}
