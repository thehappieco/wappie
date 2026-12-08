//go:build !unix

package numalert

import "errors"

// lockFile needs flock, which only Unix systems have; the server runs on
// Linux. Without it no episode is kept, so nothing is mailed.
func lockFile(string) (func(), error) {
	return nil, errors.New("the number offline alerts need a Unix file lock")
}
