package numberacts_test

import (
	"testing"

	"whatserver2/internal/nonet"
)

// TestMain keeps this package's tests off the network; see internal/nonet.
func TestMain(m *testing.M) { nonet.Main(m) }
