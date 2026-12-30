package domain

import "time"

// LatestUnix is the year 2200 in Unix seconds: the bound of a date that may
// lie ahead, such as an event's start, an invitation's end or a mute's.
const LatestUnix = 7_258_118_400

// ClockMargin is how far ahead of this server's clock a date may lie. A phone
// or a WhatsApp server whose clock runs a little ahead of ours is common, and
// its time is kept as it is. internal/store/dates.go reads with the same one.
const ClockMargin = 10 * time.Minute

// earliest is before WhatsApp existed, so before anything it can date.
var earliest = time.Date(2009, 1, 1, 0, 0, 0, 0, time.UTC)

// Plausible reports whether at can be when something happened that reached
// this server at received. Other people, phones and WhatsApp write these
// dates, and a wrong one would order a conversation, hold it at the top of the
// list or outlive the retention. However late a message arrives, its time is
// plausible.
func Plausible(at, received time.Time) bool {
	return !at.Before(earliest) && !at.After(received.Add(ClockMargin))
}

// When is at, or received when at is not plausible.
func When(at, received time.Time) time.Time {
	if Plausible(at, received) {
		return at
	}
	return received
}
