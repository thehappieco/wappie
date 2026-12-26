package obs_test

import (
	"bufio"
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"whatserver2/internal/obs"
	"whatserver2/internal/pgtest"
)

// Postgres's and pgx's own errors, not ones written here.
func TestADatabaseErrorLosesTheValueItQuotes(t *testing.T) {
	pool := pgtest.Connect(t)
	const words = "see you \"at eight\",\nMaria (SQLSTATE 1) ok"
	type note struct{ Text string }
	for _, c := range []struct {
		query string
		arg   any
		want  string
	}{
		{"SELECT $1::uuid", words, `ERROR: invalid input syntax for type uuid: "…" (SQLSTATE 22P02)`},
		{"SELECT $1::timestamptz", words, `ERROR: invalid input syntax for type timestamp with time zone: "…" (SQLSTATE 22007)`},
		{"SELECT $1::int", "99999999999999999999", `ERROR: value "…" is out of range for type integer (SQLSTATE 22003)`},
		{"SELECT $1::date", "2026-13-45", `ERROR: date/time field value out of range: "…" (SQLSTATE 22008)`},
		{"SELECT $1::uuid[]", words, `ERROR: malformed array literal: "…" (SQLSTATE 22P02)`},
		{"SELECT now() AT TIME ZONE $1", words, `ERROR: time zone "…" not recognized (SQLSTATE 22023)`},
		{"SELECT $1::tsquery", words, `ERROR: syntax error in tsquery: "…" (SQLSTATE 42601)`},
		{"SELECT $1::tsquery", "!", `ERROR: no operand in tsquery: "…" (SQLSTATE 42601)`},
		{"SELECT $1::int", note{words}, `failed to encode args[0]: unable to encode … into binary format for int4 (OID 23): cannot find encode plan`},
		{"SELECT $1::text", []string{words + ` into text format for you`}, `failed to encode args[0]: unable to encode … into text format for text (OID 25): cannot find encode plan`},
		// What quotes the query, and no value, stays.
		{"SELECT $1::text FROM nowhere", words, `ERROR: relation "nowhere" does not exist (SQLSTATE 42P01)`},
	} {
		var out any
		err := pool.QueryRow(context.Background(), c.query, c.arg).Scan(&out)
		if err == nil {
			t.Errorf("%s took %v", c.query, c.arg)
			continue
		}
		got := obs.Redact(err.Error())
		if got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.query, got, c.want)
		}
		if again := obs.Redact(got); again != got {
			t.Errorf("a second mask changed %q to %q", got, again)
		}
	}
	// Postgres's message alone, without what pgx puts around it.
	if got := obs.Redact(`invalid input syntax for type uuid: "see you"`); got != `invalid input syntax for type uuid: "…"` {
		t.Error(got)
	}
}

type lines chan string

func (l lines) Write(p []byte) (int, error) {
	l <- string(p)
	return len(p), nil
}

// net/http's own line, through the log package as main sets it.
func TestAReplyNobodyAskedForIsNotQuoted(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck // a test's listener
	answered := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close() //nolint:errcheck // a test's connection
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
			return
		}
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n") //nolint:errcheck // the client would fail
		<-answered
		io.WriteString(conn, "see you \"at eight\", Maria") //nolint:errcheck // nothing would be logged
	}()

	out := make(lines, 1)
	before := log.Writer()
	log.SetOutput(obs.Stderr(out))
	defer log.SetOutput(before)
	client := &http.Client{Transport: &http.Transport{}}
	resp, err := client.Get("http://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close() //nolint:errcheck // it is empty
	close(answered)
	select {
	case line := <-out:
		if !strings.Contains(line, `Unsolicited response received on idle HTTP channel starting with "…"; err=`) || strings.Contains(line, "Maria") {
			t.Error(line)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("net/http said nothing, so this test proves nothing")
	}
}
