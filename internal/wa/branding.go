package wa

import (
	"fmt"
	"sync"

	"go.mau.fi/whatsmeow/proto/waCompanionReg"
	"go.mau.fi/whatsmeow/store"
	"google.golang.org/protobuf/proto"
)

// LinkedDeviceName is the name new links show in the phone's Linked devices.
const LinkedDeviceName = "wappie"

// linkedDevicePlatform is the platform type registered with the name. The
// phone hides the name of an UNKNOWN (whatsmeow's default) companion and lists
// it as "Other device"; DESKTOP shows the name alone, without a browser label.
// whatsmeow reads the type only for the QR suffix, which applyClientPolicy
// fixes at "other web client" (what UNKNOWN sent), and for passkey pairing,
// which is unused here.
// The history-sync request (RequireFullSync, HistorySyncConfig) is unchanged.
const linkedDevicePlatform = waCompanionReg.DeviceProps_DESKTOP

var linkedDeviceBrand sync.Once

// configureLinkedDeviceName runs before NewRegistry can create any clients.
// whatsmeow's device properties are process-global. Initialize them once,
// then never write them while pairing or reconnect goroutines can build
// payloads. Any other name fails instead of changing other clients' identity.
func configureLinkedDeviceName(name string) error {
	if name == "" {
		name = LinkedDeviceName
	}
	if name != LinkedDeviceName {
		return fmt.Errorf("wa: linked device name must be %s, got %q", LinkedDeviceName, name)
	}
	linkedDeviceBrand.Do(func() {
		// Only the display name and its platform type change. Keep the
		// upstream version, history-sync request and capabilities, and the
		// registration/login payload generation.
		store.DeviceProps.Os = proto.String(LinkedDeviceName)
		store.DeviceProps.PlatformType = linkedDevicePlatform.Enum()
	})
	return nil
}
