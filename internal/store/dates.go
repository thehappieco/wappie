package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// What writes a date to a row bounds it (domain.Plausible). These read rows an
// older build stored without that: timestamptz holds infinity and years no
// answer can carry, and one of them would refuse the whole answer. Such a date
// reads as none, and the row sorts by when it was stored. The bound is in SQL
// so that a row's date, its place and its cursor always agree.
const (
	// firstDate and lastDate are domain.Plausible's bounds, received now.
	firstDate = `timestamptz '2009-01-01 00:00:00+00'`
	lastDate  = `(now() + interval '10 minutes')`
	// latestDate is domain.LatestUnix, for a date that may lie ahead.
	latestDate = `timestamptz '2200-01-01 00:00:00+00'`
)

// datedSQL is a column's date, or NULL when it is not plausible.
func datedSQL(col string) string {
	return `CASE WHEN ` + col + ` BETWEEN ` + firstDate + ` AND ` + lastDate + ` THEN ` + col + ` END`
}

// whenSQL is when a row of messages, receipts or group_changes happened: its
// date, or when it was stored.
func whenSQL(table string) string {
	return `coalesce(` + datedSQL(table+`.ts`) + `, ` + table + `.created_at)`
}

// orderSQL is the time the messages m matching where sort by, a condition on a
// device or on its conversations k. It is the column the indexes hold, but for
// a wrong date in there: whenSQL is in no index, and reads and sorts them all.
// The two ends of the index say whether there is one.
func orderSQL(ctx context.Context, tx pgx.Tx, conversations, where string, args ...any) (string, error) {
	const at = `coalesce(m.ts, m.created_at)`
	end := func(order string) string {
		return `(SELECT ` + at + ` FROM messages m WHERE ` + where + ` ORDER BY ` + order + ` LIMIT 1)`
	}
	var wrong bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM `+conversations+`
		 WHERE `+end(at+` DESC, m.seq DESC`)+` > `+lastDate+`
		    OR `+end(at+`, m.seq`)+` < `+firstDate+`)`, args...).Scan(&wrong)
	if wrong {
		return whenSQL("m"), err
	}
	return at, err
}

// newestSQL is the date of a chat's newest message. last_ts only moves
// forward, so one that is not plausible is found again from the messages.
func newestSQL(chat string) string {
	return `CASE WHEN ` + chat + `.last_ts IS NOT NULL THEN coalesce(` + datedSQL(chat+`.last_ts`) + `,
		(SELECT max(` + whenSQL("n") + `) FROM messages n
		  WHERE n.device_id = ` + chat + `.device_id AND n.chat_key = ` + chat + `.chat_key)) END`
}

// writable returns t, or nil for a date outside the years 1 to 9998: the
// column would hold it, and no answer can. A time zone may move the last hours
// of 9999 past it.
func writable(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	if y := t.UTC().Year(); y < 1 || y >= 9999 {
		return nil
	}
	return t
}
