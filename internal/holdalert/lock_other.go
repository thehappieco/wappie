//go:build !unix

package holdalert

import "errors"

// lockFile needs flock, which only Unix systems have; the server runs on
// Linux. Without it nothing is mailed.
func lockFile(string) (func(), error) {
	return nil, errors.New("the contract hold alerts need a Unix file lock")
}
