package activity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/client/owner"
)

func record(id, state, title string) owner.Record {
	var r owner.Record
	data := fmt.Sprintf(`{"id": %q, "state": %q, "time": "2026-12-19T01:02:03Z", "extra": [1, 2], "facts": {"principal": {"name": "work"}, "connection": "github", "title": %q}}`, id, state, title)
	if err := json.Unmarshal([]byte(data), &r); err != nil {
		panic(err)
	}
	return r
}

// source answers each read of the requests with the next list, then ends the test's context.
type source struct {
	lists   [][]owner.Record
	stop    context.CancelFunc
	answers []string
	err     error
}

func (s *source) Requests(context.Context) ([]owner.Record, error) {
	if len(s.lists) == 0 {
		s.stop()
		return nil, context.Canceled
	}
	list := s.lists[0]
	s.lists = s.lists[1:]
	return list, nil
}

func (s *source) Answer(_ context.Context, id, choice string, minutes int) error {
	s.answers = append(s.answers, fmt.Sprint(id, " ", choice, " ", minutes))
	return s.err
}

func TestPrintListsOldestFirst(t *testing.T) {
	list := []owner.Record{record("C", "pending", "Push to main"), record("B", "denied", ""), record("A", "allowed", "Read an issue")}
	list[1].Facts.Operation, list[1].Facts.Connection = &owner.Operation{ID: "repos.delete"}, ""
	var out bytes.Buffer
	if err := Print(context.Background(), &source{lists: [][]owner.Record{list}}, &out, false, false, true); err != nil {
		t.Fatal(err)
	}
	when := list[0].Time.Local().Format("Jan 02 15:04:05")
	want := when + "  allowed  work  github  Read an issue\n" +
		when + "  denied  work  -  repos.delete\n" +
		when + "  pending  work  github  Push to main\n\a"
	if out.String() != want {
		t.Errorf("printed\n%q\nwant\n%q", out.String(), want)
	}
}

func TestControlCharactersStayOffTheScreen(t *testing.T) {
	hostile := record("A", "pending", "")
	hostile.Facts.Title = "Push\x1b[2J\x1b[1;1Hto main\nallowed"
	if got := cells(hostile)[titleColumn]; got != "Push\ufffd[2J\ufffd[1;1Hto main\ufffdallowed" {
		t.Errorf("title = %q", got)
	}
	var out bytes.Buffer
	if err := Print(context.Background(), &source{lists: [][]owner.Record{{hostile}}}, &out, false, false, false); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "\n") != 1 || strings.ContainsRune(out.String(), escape) {
		t.Errorf("printed %q", out.String())
	}
}

func TestFollowPrintsOnlyWhatChanged(t *testing.T) {
	previous := pollEvery
	pollEvery = time.Millisecond
	defer func() { pollEvery = previous }()
	ctx, stop := context.WithCancel(context.Background())
	lists := [][]owner.Record{
		{record("A", "pending", "Push")},
		{record("A", "pending", "Push")},
		{record("B", "pending", "Merge"), record("A", "allowed", "Push")},
	}
	var out bytes.Buffer
	err := Print(ctx, &source{lists: lists, stop: stop}, &out, true, true, false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("printed %d lines: %s", len(lines), out.String())
	}
	for i, want := range []string{`"id": "A", "state": "pending"`, `"id": "A", "state": "allowed"`, `"id": "B", "state": "pending"`} {
		// Each line is the whole record as the Perimeter sent it, on one line.
		if !strings.Contains(lines[i], want) || !strings.Contains(lines[i], `"extra": [1, 2]`) || strings.Contains(lines[i], "\a") {
			t.Errorf("line %d = %s", i, lines[i])
		}
	}
}

func TestSelectionFollowsItsRequest(t *testing.T) {
	var b browser
	if !b.load([]owner.Record{record("A", "allowed", ""), record("B", "pending", ""), record("C", "denied", "")}, "") {
		t.Error("a first waiting request did not ring")
	}
	if ids := fmt.Sprint(b.records[0].ID, b.records[1].ID, b.records[2].ID); ids != "BAC" {
		t.Errorf("waiting requests are not first: %s", ids)
	}
	b.move(2)
	b.move(5)
	if b.row != 2 {
		t.Errorf("row = %d", b.row)
	}
	// A newer request arrives: the selection stays on C, and a request already waiting does not ring again.
	if b.load([]owner.Record{record("D", "allowed", ""), record("A", "allowed", ""), record("B", "pending", ""), record("C", "denied", "")}, "C") {
		t.Error("rang without a new waiting request")
	}
	if b.records[b.row].ID != "C" {
		t.Errorf("selected %s", b.records[b.row].ID)
	}
	// Resting on the first row shows whatever is newest there.
	b.move(-9)
	b.load([]owner.Record{record("E", "pending", ""), record("B", "pending", "")}, "B")
	if b.row != 0 || b.records[0].ID != "E" {
		t.Errorf("row %d holds %s", b.row, b.records[b.row].ID)
	}
	// The selected request is gone.
	b.move(1)
	b.load([]owner.Record{record("E", "allowed", "")}, "B")
	if b.row != 0 {
		t.Errorf("row = %d", b.row)
	}
}

func text(lines []line) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = strings.TrimRight(l.text, " ")
	}
	return out
}

func TestScreen(t *testing.T) {
	var b browser
	b.load([]owner.Record{record("A", "allowed", "Read an issue"), record("B", "pending", "Push to main")}, "")
	b.status = "Denied: x"
	lines := b.screen(60, 8)
	when := b.records[0].Time.Local().Format("Jan 02 15:04:05")
	want := []string{
		"── Approvals (1) " + strings.Repeat("─", 43),
		when + "  pending  work  github  Push to main",
		"── Activity " + strings.Repeat("─", 48),
		when + "  allowed  work  github  Read an issue",
		"", "",
		"Denied: x",
		string([]rune(controls)[:59]) + "…",
	}
	if got := text(lines); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("screen\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for i, l := range lines {
		if len([]rune(l.text)) != 60 {
			t.Errorf("line %d is %d cells wide", i, len([]rune(l.text)))
		}
	}
	// The selected row is reversed, a waiting one bold, and the state's cells are colored.
	if selected := lines[1]; selected.style != "7;1" || selected.color != yellow || selected.text[selected.from:selected.to] != "pending" {
		t.Errorf("selected row = %+v", selected)
	}
	if rendered := string(render(lines)); !strings.Contains(rendered, "\x1b[33mpending\x1b[0;7;1m") || !strings.Contains(rendered, "\x1b[8;1H") {
		t.Errorf("rendered %q", rendered)
	}

	empty := browser{}
	empty.load(nil, "")
	if got := text(empty.screen(50, 6)); got[1] != "No pending requests to review right now." || !strings.HasPrefix(got[0], "── Approvals (0) ") {
		t.Errorf("empty screen = %q", got)
	}
}

func TestScreenScrollsToTheSelection(t *testing.T) {
	var b browser
	var list []owner.Record
	for i := range 20 {
		list = append(list, record(fmt.Sprint("R", i), "allowed", fmt.Sprint("request ", i)))
	}
	b.load(list, "")
	// Five lines hold three rows above the status and the keys.
	for range 10 {
		b.move(1)
		b.screen(80, 5)
	}
	if got := text(b.screen(80, 5)); !strings.HasSuffix(got[2], "request 10") || !strings.HasSuffix(got[0], "request 8") {
		t.Errorf("scrolled down to %q", got)
	}
	for range 10 {
		b.move(-1)
		b.screen(80, 5)
	}
	// The first request and the two lines above it fill the three rows.
	if got := text(b.screen(80, 5)); !strings.HasSuffix(got[2], "request 0") || !strings.HasPrefix(got[1], "── Activity ") {
		t.Errorf("scrolled up to %q", got)
	}
	if got := text(b.screen(80, 9)); !strings.HasPrefix(got[0], "── Approvals (0) ") {
		t.Errorf("a taller screen starts at %q", got)
	}
}

func TestReadKeys(t *testing.T) {
	typed, terminal, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer typed.Close()
	keys, stop := make(chan byte, 16), make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		readKeys(typed, keys, stop)
	}()
	terminal.WriteString("j\x1b[A\x1b[B\x1bOAa\x1b[Cq\x03")
	var got []byte
	for range 7 {
		got = append(got, <-keys)
	}
	if want := []byte{'j', keyUp, keyDown, keyUp, 'a', 'q', keyInterrupt}; !bytes.Equal(got, want) {
		t.Errorf("keys = %v; want %v", got, want)
	}
	// A stopped reader ends, and what is typed afterwards stays for the next reader.
	close(stop)
	<-done
	terminal.WriteString("x")
	next := make([]byte, 1)
	if n, err := typed.Read(next); n != 1 || err != nil || next[0] != 'x' {
		t.Errorf("after the reader stopped, read %q, %v", next[:n], err)
	}
	terminal.Close()
}
