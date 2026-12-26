package obs_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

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
		{"SELECT $1::tsvector", "'" + words, `ERROR: syntax error in tsvector: "…" (SQLSTATE 42601)`},
		{"SELECT $1::tsquery", strings.Repeat("Maria", 700), `ERROR: word is too long in tsquery: "…" (SQLSTATE 54000)`},
		{"SELECT $1::uuid", `a" (SQLSTATE 23505) b`, `ERROR: invalid input syntax for type uuid: "…" (SQLSTATE 22P02)`},
		// pgx says an element of a list again, without quotes.
		{"SELECT $1::text[]", []any{note{"Maria"}}, `failed to encode args[0]: unable to encode … into binary format for _text (OID 1009): …`},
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

// Postgres's messages in other languages, as a server with another lc_messages
// writes them; the last one's severity has no capitals.
func TestADatabaseErrorInAnotherLanguageLosesItsValue(t *testing.T) {
	for in, want := range map[string]string{
		`release "x": ERRO: sintaxe de entrada é inválida para tipo uuid: "see you, Maria" (SQLSTATE 22P02)`:        `release "x": ERRO: sintaxe de entrada é inválida para tipo uuid: "…" (SQLSTATE 22P02)`,
		`ERRO: o valor "99999999999999999999" está fora do intervalo para o tipo de dados integer (SQLSTATE 22003)`: `ERRO: o valor "…" está fora do intervalo para o tipo de dados integer (SQLSTATE 22003)`,
		`FEHLER: ungültige Eingabesyntax für Typ uuid: »Maria« (SQLSTATE 22P02)`:                                    `FEHLER: ungültige Eingabesyntax für Typ uuid: »…« (SQLSTATE 22P02)`,
		`错误: 无效的类型 uuid 输入语法: "Maria" (SQLSTATE 22P02)`:                                                             `错误: 无效的类型 uuid 输入语法: "…" (SQLSTATE 22P02)`,
		`შეცდომა: uuid: "Maria" (SQLSTATE 22P02)`:                                                                   `შეცდომა: uuid: "…" (SQLSTATE 22P02)`,
	} {
		if got := obs.Redact(in); got != want {
			t.Errorf("\n got %s\nwant %s", got, want)
		}
	}
}

// Each error of a joined one keeps its own words and its own code.
func TestJoinedDatabaseErrorsKeepTheirOwnCodes(t *testing.T) {
	duplicate := fmt.Errorf("save the \"new\" device: %w", &pgconn.PgError{Severity: "ERROR", Message: `duplicate key value violates unique constraint "devices_pkey"`, Code: "23505"})
	value := func(v string) error {
		return fmt.Errorf("release \"x\": %w", &pgconn.PgError{Severity: "ERROR", Message: `invalid input syntax for type uuid: "` + v + `"`, Code: "22P02"})
	}
	const (
		saved    = `save the "new" device: ERROR: duplicate key value violates unique constraint "devices_pkey" (SQLSTATE 23505)`
		released = `release "x": ERROR: invalid input syntax for type uuid: "…" (SQLSTATE 22P02)`
	)
	for _, v := range []string{"Maria", `a "quoted" Maria`, "Maria (SQLSTATE 23505)\nsave: ERROR: Maria"} {
		if got := obs.Redact(errors.Join(duplicate, value(v)).Error()); got != saved+"\n"+released {
			t.Errorf("%q last:\n%s", v, got)
		}
		if got := obs.Redact(errors.Join(value(v), duplicate).Error()); got != released+"\n"+saved {
			t.Errorf("%q first:\n%s", v, got)
		}
	}
	// An odd quote hides where the first one ends: the value goes, and more.
	if got := obs.Redact(errors.Join(value(`see "you, Maria`), duplicate).Error()); strings.Contains(got, "Maria") {
		t.Error(got)
	}
}

// net/http's own errors about a reply that is none.
func TestAReplyThatIsNoneIsNotQuoted(t *testing.T) {
	const ok = "HTTP/1.1 200 OK\r\n"
	for reply, want := range map[string]string{
		"see \"you\", Maria\r\n\r\n":                                         `malformed HTTP status code "…"`,
		"Maria\r\n\r\n":                                                      `malformed HTTP response "…"`,
		"Maria 200 OK\r\n\r\n":                                               `malformed HTTP version "…"`,
		ok + "see \"you\" at eight, Maria\r\n\r\n":                           `malformed MIME header: missing colon: "…"`,
		ok + " Maria: x\r\n\r\n":                                             `malformed MIME header initial line: "…"`,
		ok + "Content-Length: Maria\r\n\r\n":                                 `bad Content-Length "…"`,
		ok + "Content-Length: 1\r\nContent-Length: Maria\r\n\r\n":            `multiple Content-Length headers; got ["…"]`,
		ok + "Transfer-Encoding: Maria\r\n\r\n":                              `unsupported transfer encoding: "…"`,
		ok + "Transfer-Encoding: a\r\nTransfer-Encoding: Maria\r\n\r\n":      `too many transfer encodings: ["…"]`,
		"HTTP/1.1 302 Found\r\nLocation: http://x:Maria/\r\n\r\n":            `failed to parse Location header "…"`,
		ok + "Transfer-Encoding: chunked\r\nTrailer: Content-Length\r\n\r\n": `bad trailer key "…"`,
	} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close() //nolint:errcheck // a test's connection
			if _, err := http.ReadRequest(bufio.NewReader(conn)); err == nil {
				io.WriteString(conn, reply) //nolint:errcheck // the client would fail
			}
		}()
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		resp, err := client.Get("http://" + ln.Addr().String())
		ln.Close() //nolint:errcheck // a test's listener
		if err == nil {
			resp.Body.Close() //nolint:errcheck // a test's reply
			t.Errorf("%q was taken", reply)
			continue
		}
		if got := obs.Redact(err.Error()); !strings.Contains(got, want) || strings.Contains(got, "Maria") {
			t.Errorf("%q:\n got %s\nwant %s", reply, got, want)
		}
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
