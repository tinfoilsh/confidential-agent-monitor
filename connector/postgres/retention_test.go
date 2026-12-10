package postgres_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/postgres"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector/connectortest"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
)

const (
	parse = iota
	bind
	execute
	closeStatement
	sync
	query
	kinds
)

var (
	names   = []string{"", "s1", "s2"}
	portals = []string{"", "p"}
	// Each effect is the value or command tag a client sees when the query runs.
	queries = []struct{ sql, effect string }{
		{"select 'a'", "a"}, {"select 'b'", "b"}, {"selec", ""}, {"select 1/0", ""},
		{"deallocate s1", "DEALLOCATE"}, {"deallocate all", "DEALLOCATE ALL"},
		{"begin", "BEGIN"}, {"rollback", "ROLLBACK"}, {"select 'refused'", "refused"},
		{"prepare s1 as select 'c'", "c"}, {"select 1; prepare s2 as select 'd'", "d"}, {"execute s1", ""}, {"deallocate s2", "DEALLOCATE"}, {"discard all", "DISCARD ALL"},
	}
)

const inventory = "select statement from pg_prepared_statements where name in ('s1', 's2')"

func op(kind, arg int) byte { return byte(kind + kinds*arg) }

func parseOp(name, query int) byte { return op(parse, name+len(names)*query) }

// FuzzRetainedStatements runs a trace of messages through the connector, then runs every statement and portal the server kept: an approval still held must describe each.
func FuzzRetainedStatements(f *testing.F) {
	serve := startPostgres(f)
	f.Add([]byte{parseOp(1, 0), op(sync, 0), parseOp(0, 2), op(closeStatement, 1), op(sync, 0)})
	f.Add([]byte{parseOp(1, 0), op(sync, 0), parseOp(0, 4), op(sync, 0)})
	f.Add([]byte{parseOp(0, 0), op(sync, 0), parseOp(2, 2), parseOp(0, 1), op(sync, 0)})
	f.Add([]byte{parseOp(0, 0), op(bind, 0), op(execute, 0), op(sync, 0), op(query, 8), parseOp(1, 8), op(bind, 1), op(execute, 0), op(sync, 0)})
	f.Add([]byte{parseOp(1, 0), op(sync, 0), parseOp(0, 2), op(query, 1), op(query, 4), op(sync, 0)})
	f.Add([]byte{parseOp(1, 5)})
	f.Add([]byte{op(query, 9), op(query, 10), parseOp(0, 11), op(query, 12), op(sync, 0)})
	f.Add([]byte{parseOp(0, 10), parseOp(0, 9), op(bind, 0), op(execute, 0), op(sync, 0), op(query, 13)})
	f.Fuzz(func(t *testing.T, trace []byte) {
		gate := &connectortest.Gate{Refuse: func(o facts.Observation) bool { return o.Parameters["sql"] == "select 'refused'" }}
		client, server := net.Pipe()
		defer client.Close()
		go serve(t.Context(), server, "", connector.Target{}, gate.Gate)
		client.SetDeadline(time.Now().Add(time.Minute))
		in, out := pgproto3.NewFrontend(client, nil), pgproto3.NewFrontend(nil, client)
		send := func(msgs ...pgproto3.FrontendMessage) {
			for _, msg := range msgs {
				out.Send(msg)
			}
			if err := out.Flush(); err != nil {
				t.Error(err)
			}
		}
		effects := func(ready int) (seen []string) {
			for ready > 0 {
				msg, err := in.Receive()
				if err != nil {
					t.Fatal(err)
				}
				switch msg := msg.(type) {
				case *pgproto3.DataRow:
					seen = append(seen, string(msg.Values[0]))
				case *pgproto3.CommandComplete:
					if tag := string(msg.CommandTag); !strings.HasPrefix(tag, "SELECT") {
						seen = append(seen, tag)
					}
				case *pgproto3.ReadyForQuery:
					ready--
				}
			}
			return seen
		}
		send(&pgproto3.StartupMessage{ProtocolVersion: pgproto3.ProtocolVersionNumber, Parameters: map[string]string{"user": "postgres", "database": "postgres"}})
		effects(1)

		var msgs []pgproto3.FrontendMessage
		for _, b := range trace {
			arg := int(b) / kinds
			switch int(b) % kinds {
			case parse:
				msgs = append(msgs, &pgproto3.Parse{Name: names[arg%len(names)], Query: queries[arg/len(names)%len(queries)].sql})
			case bind:
				msgs = append(msgs, &pgproto3.Bind{PreparedStatement: names[arg%len(names)], DestinationPortal: portals[arg/len(names)%len(portals)]})
			case execute:
				msgs = append(msgs, &pgproto3.Execute{Portal: portals[arg%len(portals)]})
			case closeStatement:
				msgs = append(msgs, &pgproto3.Close{ObjectType: 'S', Name: names[arg%len(names)]})
			case sync:
				msgs = append(msgs, &pgproto3.Sync{})
			case query:
				msgs = append(msgs, &pgproto3.Query{String: queries[arg%len(queries)].sql})
			}
		}
		// The server skips a Query after an error until the next Sync, so the end of the trace is a statement it reports missing.
		sent := make(chan struct{})
		go func() {
			send(append(msgs, &pgproto3.Sync{}, &pgproto3.Describe{ObjectType: 'S', Name: "end"}, &pgproto3.Sync{})...)
			close(sent)
		}()
		for {
			msg, err := in.Receive()
			if err != nil {
				t.Fatal(err)
			}
			if failure, failed := msg.(*pgproto3.ErrorResponse); failed && strings.Contains(failure.Message, `"end"`) {
				break
			}
		}
		effects(1)
		<-sent

		// A statement can drop itself as it runs, so what a probe runs must be described by an approval held when it was sent.
		probe := func(name string, msgs ...pgproto3.FrontendMessage) {
			held := gate.Approvals()
			send(msgs...)
			for _, effect := range effects(1) {
				if !slices.ContainsFunc(held, func(a connectortest.Approval) bool {
					// A query's command tag is also one of its effects.
					return a.Held && slices.ContainsFunc(queries, func(q struct{ sql, effect string }) bool {
						return q.sql == a.Parameters["sql"] && (q.effect == effect || strings.EqualFold(strings.Fields(q.sql)[0], effect))
					})
				}) {
					t.Errorf("%s ran %q with no approval held for it", name, effect)
				}
			}
		}
		probe("portal p", &pgproto3.Execute{Portal: "p"}, &pgproto3.Sync{})
		send(&pgproto3.Parse{Name: "abort", Query: "abort"}, &pgproto3.Bind{PreparedStatement: "abort"}, &pgproto3.Execute{}, &pgproto3.Sync{})
		effects(1)
		// Every approval still held must describe a statement the server still has.
		send(&pgproto3.Parse{Name: "inventory", Query: inventory}, &pgproto3.Bind{PreparedStatement: "inventory"}, &pgproto3.Execute{}, &pgproto3.Describe{ObjectType: 'S'}, &pgproto3.Sync{})
		live, unnamed := map[string]int{}, false
		for ready := false; !ready; {
			msg, err := in.Receive()
			if err != nil {
				t.Fatal(err)
			}
			switch msg := msg.(type) {
			case *pgproto3.DataRow:
				live[string(msg.Values[0])]++
			case *pgproto3.ParameterDescription:
				unnamed = true
			case *pgproto3.ReadyForQuery:
				ready = true
			}
		}
		for _, a := range gate.Approvals() {
			switch sql, _ := a.Parameters["sql"].(string); {
			case !a.Held || sql == "abort" || sql == inventory:
			case live[sql] > 0:
				live[sql]--
			case unnamed:
				unnamed = false
			default:
				t.Errorf("an approval for %q is held but the server has no statement with it", sql)
			}
		}
		for _, name := range names {
			probe(fmt.Sprintf("statement %q", name), &pgproto3.Bind{PreparedStatement: name}, &pgproto3.Execute{}, &pgproto3.Sync{})
		}
	})
}

// Fuzzing workers reach the server their coordinator started through this variable, since they are stopped without cleaning up.
const serverVariable = "CONNECTORTEST_POSTGRES_PORT"

func startPostgres(f *testing.F) connector.Serve {
	port := os.Getenv(serverVariable)
	if port == "" {
		port = strconv.Itoa(runPostgres(f))
		f.Setenv(serverVariable, port)
	}
	r, err := postgres.Parse(json.RawMessage(fmt.Sprintf(`{"url": "postgres://postgres@127.0.0.1:%s/postgres?sslmode=disable"}`, port)))
	if err != nil {
		f.Fatal(err)
	}
	return r.Handler(new(net.Dialer).DialContext, func(context.Context) (string, error) { return "", nil }, func(context.Context, string) *tls.Config { return nil }, time.Minute)
}

func runPostgres(f *testing.F) int {
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		f.Skip("PostgreSQL is not installed")
	}
	dir := f.TempDir()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	data := filepath.Join(dir, "data")
	for _, args := range [][]string{
		{"initdb", "-D", data, "-U", "postgres", "--auth=trust"},
		{"pg_ctl", "-D", data, "-l", filepath.Join(dir, "log"), "-w", "-o", fmt.Sprintf("-k %s -p %d -c listen_addresses=127.0.0.1", dir, port), "start"},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			f.Fatalf("%s: %v\n%s", args[0], err, out)
		}
	}
	f.Cleanup(func() { exec.Command("pg_ctl", "-D", data, "-m", "immediate", "stop").Run() })
	return port
}
