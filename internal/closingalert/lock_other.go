//go:build !unix

package closingalert

import "errors"

// lockFile needs flock, which only Unix systems have; the server runs on
// Linux. Without it nothing is mailed.
func lockFile(string) (func(), error) {
	return nil, errors.New("the contract closing alerts need a Unix file lock")
}
