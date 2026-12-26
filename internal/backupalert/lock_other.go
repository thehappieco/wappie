//go:build !unix

package backupalert

import "errors"

// lockFile needs flock, which only Unix systems have; the server runs on
// Linux. Without it nothing is mailed.
func lockFile(string) (func(), error) {
	return nil, errors.New("the backup-age alert needs a Unix file lock")
}
