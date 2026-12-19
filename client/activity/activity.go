// Package activity shows a Perimeter's requests in a terminal and answers the ones that wait for approval.
package activity

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/jsontext"
	"github.com/tinfoilsh/confidential-agent-monitor/client/owner"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

const (
	// A request allowed for a while is allowed for this long, as the console's button does.
	allowMinutes = 15
	// How often a browser looks whether its terminal changed size.
	resizeCheckEvery = 250 * time.Millisecond
	timeLayout       = "Jan 02 15:04:05"
	columnGap        = "  "
	// The columns of a request that the browser refers to.
	stateColumn = 1
	titleColumn = 4
	columns     = 5
)

// The requests are read again this often, as the console does.
var pollEvery = 5 * time.Second

// ErrInterrupted ends Browse when its user presses Ctrl-C.
var ErrInterrupted = errors.New("interrupted")

// Source is the part of the owner API that activity uses. owner.API is one.
type Source interface {
	Requests(ctx context.Context) ([]owner.Record, error)
	Answer(ctx context.Context, id, choice string, minutes int) error
}

// Run browses the requests when in and out are a terminal, and otherwise prints them, oldest first. With follow
// or asJSON it prints in a terminal too.
func Run(ctx context.Context, source Source, in, out *os.File, follow, asJSON bool) error {
	terminal := term.IsTerminal(int(out.Fd()))
	if terminal && term.IsTerminal(int(in.Fd())) && !follow && !asJSON {
		return Browse(ctx, source, in, out)
	}
	return Print(ctx, source, out, follow, asJSON, terminal)
}

// Print writes each request as a line, oldest first, and with follow goes on with new requests and changes of state.
// ring rings the terminal's bell for each request that waits for approval.
func Print(ctx context.Context, source Source, w io.Writer, follow, asJSON, ring bool) error {
	var seen map[string]string
	for {
		records, err := source.Requests(ctx)
		if err != nil {
			return err
		}
		for _, record := range slices.Backward(records) {
			if state, shown := seen[record.ID]; shown && state == record.State {
				continue
			}
			line := strings.Join(cells(record), columnGap)
			if asJSON {
				if line, err = jsontext.Line(record.Raw); err != nil {
					return err
				}
			}
			if record.State == owner.StatePending && ring {
				line += "\n" + bell
			} else {
				line += "\n"
			}
			if _, err := io.WriteString(w, line); err != nil {
				return err
			}
		}
		if !follow {
			return nil
		}
		seen = map[string]string{}
		for _, record := range records {
			seen[record.ID] = record.State
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pollEvery):
		}
	}
}

// cells are a request's columns: when, state, who, connection and what.
func cells(record owner.Record) []string {
	connection, title := record.Facts.Connection, record.Facts.Title
	if connection == "" {
		connection = "-"
	}
	if title == "" && record.Facts.Operation != nil {
		title = record.Facts.Operation.ID
	}
	shown := []string{record.Time.Local().Format(timeLayout), record.State, record.Facts.Principal.Name, connection, title}
	for i, cell := range shown {
		shown[i] = strings.Map(visible, cell)
	}
	return shown
}

// visible replaces a control character, with which a request's sender could otherwise write over the screen.
func visible(r rune) rune {
	if unicode.IsControl(r) {
		return unicode.ReplacementChar
	}
	return r
}

type answer struct {
	choice  string
	minutes int
	done    string
}

var answers = map[byte]answer{
	'a': {owner.Once, 0, "Allowed once"},
	't': {owner.Save, allowMinutes, fmt.Sprintf("Allowed for %d minutes", allowMinutes)},
	'd': {owner.Deny, 0, "Denied"},
}

var controls = fmt.Sprintf(" ↑/↓ j/k move   a allow once   t allow for %d min   d deny   q quit", allowMinutes)

// ANSI colors and styles.
const (
	red    = 31
	green  = 32
	yellow = 33
	cyan   = 36

	bold     = "1"
	dim      = "2"
	reversed = "7"
)

// Terminal sequences: the alternate screen without a cursor or wrapping at the last column, and back.
const (
	enterScreen = "\x1b[?1049h\x1b[?25l\x1b[?7l"
	leaveScreen = "\x1b[0m\x1b[?7h\x1b[?25h\x1b[?1049l"
	bell        = "\a"
)

var stateColors = map[string]int{"pending": yellow, "allowed": green, "denied": red, "refused": red, "revoked": red}

// browser is the screen's state: the requests with the waiting ones first, the selected row and the first line shown.
type browser struct {
	records     []owner.Record
	waiting     map[string]bool
	row, top    int
	status      string
	statusColor int
}

// move selects the row above or below.
func (b *browser) move(by int) {
	b.row = max(min(b.row+by, len(b.records)-1), 0)
}

// load takes a new list. The selection stays on its request, except that one resting on the first row stays there to
// show the newest. It reports whether a request newly waits for approval.
func (b *browser) load(records []owner.Record, selected string) (rings bool) {
	slices.SortStableFunc(records, func(x, y owner.Record) int {
		return btoi(x.State != owner.StatePending) - btoi(y.State != owner.StatePending)
	})
	b.records = records
	waiting := map[string]bool{}
	for _, record := range records {
		if record.State == owner.StatePending {
			waiting[record.ID] = true
			rings = rings || !b.waiting[record.ID]
		}
	}
	b.waiting = waiting
	at := slices.IndexFunc(records, func(r owner.Record) bool { return r.ID == selected })
	if b.row == 0 || selected == "" || at < 0 {
		at = 0
	}
	b.row = at
	return rings
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// line is one row of the screen: text of the screen's width and how to show it.
type line struct {
	text  string
	style string
	// The state's cells, shown in color.
	from, to int
	color    int
}

func fit(text string, width int) string {
	runes := []rune(text)
	if len(runes) > width {
		return string(runes[:max(width-1, 0)]) + "…"
	}
	return text + strings.Repeat(" ", width-len(runes))
}

// screen lays the requests out in height lines of width cells: the waiting ones under one heading, the rest under
// another, then a line for status and one for the keys.
func (b *browser) screen(width, height int) []line {
	rows := max(height-2, 1)
	approvals := len(b.waiting)
	heading := func(title string, color int) line {
		runes := []rune(title)
		return line{text: fit(title+strings.Repeat("─", max(width-len(runes), 0)), width), style: fmt.Sprintf("%s;%d", bold, color)}
	}
	// Each entry is a heading or note, or the index of a request.
	type entry struct {
		line   line
		record int
	}
	color := green
	if approvals > 0 {
		color = yellow
	}
	entries := []entry{{heading(fmt.Sprintf("── Approvals (%d) ", approvals), color), -1}}
	for i := range approvals {
		entries = append(entries, entry{record: i})
	}
	if approvals == 0 {
		entries = append(entries, entry{line{text: fit("No pending requests to review right now.", width), style: dim}, -1})
	}
	entries = append(entries, entry{heading("── Activity ", cyan), -1})
	for i := approvals; i < len(b.records); i++ {
		entries = append(entries, entry{record: i})
	}
	at := 0
	if len(b.records) > 0 {
		at = slices.IndexFunc(entries, func(e entry) bool { return e.record == b.row })
	}
	above := at - 1
	if b.row == 0 {
		above = 0
	}
	b.top = max(min(b.top, above), at-rows+1)

	table := make([][]string, len(b.records))
	widths := make([]int, columns)
	for i, record := range b.records {
		table[i] = cells(record)
		for column, cell := range table[i] {
			widths[column] = max(widths[column], len([]rune(cell)))
		}
	}
	var lines []line
	for _, e := range entries[min(b.top, len(entries)):min(b.top+rows, len(entries))] {
		if e.record < 0 {
			lines = append(lines, e.line)
			continue
		}
		var text strings.Builder
		for column, cell := range table[e.record] {
			text.WriteString(cell + strings.Repeat(" ", widths[column]-len([]rune(cell))) + columnGap)
		}
		state := b.records[e.record].State
		l := line{text: fit(strings.TrimRight(text.String(), " "), width), from: widths[stateColumn-1] + len(columnGap), color: stateColors[state]}
		l.to = l.from + len([]rune(state))
		var style []string
		if e.record == b.row {
			style = append(style, reversed)
		}
		if state == owner.StatePending {
			style = append(style, bold)
		}
		l.style = strings.Join(style, ";")
		lines = append(lines, l)
	}
	for len(lines) < height-2 {
		lines = append(lines, line{text: fit("", width)})
	}
	if height >= 2 {
		lines = append(lines[:height-2], line{text: fit(b.status, width), style: fmt.Sprint(b.statusColor)})
	}
	lines = append(lines, line{text: fit(controls, width), style: reversed})
	return lines[max(len(lines)-max(height, 1), 0):]
}

// render writes the screen as terminal output.
func render(lines []line) []byte {
	var out bytes.Buffer
	for y, l := range lines {
		runes := []rune(l.text)
		from, to := min(l.from, len(runes)), min(l.to, len(runes))
		fmt.Fprintf(&out, "\x1b[%d;1H\x1b[0;%sm%s", y+1, l.style, string(runes[:from]))
		if to > from && l.color != 0 {
			fmt.Fprintf(&out, "\x1b[%dm%s\x1b[0;%sm", l.color, string(runes[from:to]), l.style)
			from = to
		}
		fmt.Fprintf(&out, "%s\x1b[0m", string(runes[from:]))
	}
	return out.Bytes()
}

// Keys other than a letter.
const (
	keyUp byte = iota + 1
	keyDown
	keyInterrupt
)

// What a terminal sends for those keys: an escape, a bracket or an O, then A or B for an arrow; and Ctrl-C.
const (
	escape     = 0x1b
	ctrlC      = 0x03
	keysAtOnce = 64
	// How long the reader waits for a key before it looks whether to stop.
	keyWait = 100 * time.Millisecond
)

// How far into an arrow key's sequence the input is.
const (
	plain = iota
	escaped
	bracketed
)

// readKeys sends each key the browser knows, until in ends or stop closes.
func readKeys(in *os.File, keys chan<- byte, stop <-chan struct{}) {
	defer close(keys)
	fd := int(in.Fd())
	buffer := make([]byte, keysAtOnce)
	sequence := plain
	for {
		select {
		case <-stop:
			return
		default:
		}
		// The wait for a key has an end, so that a reader that was stopped takes no key typed later.
		var ready unix.FdSet
		ready.Set(fd)
		wait := unix.NsecToTimeval(int64(keyWait))
		if n, err := unix.Select(fd+1, &ready, nil, nil, &wait); err == unix.EINTR || err == nil && n == 0 {
			continue
		} else if err != nil {
			return
		}
		n, err := in.Read(buffer)
		for _, c := range buffer[:n] {
			key := byte(0)
			switch {
			case sequence == escaped && (c == '[' || c == 'O'):
				sequence = bracketed
				continue
			case sequence == bracketed && c == 'A':
				key = keyUp
			case sequence == bracketed && c == 'B':
				key = keyDown
			case c == escape:
				sequence = escaped
				continue
			case c == ctrlC:
				key = keyInterrupt
			case sequence == plain:
				key = c
			}
			sequence = plain
			if key == 0 {
				continue
			}
			select {
			case keys <- key:
			case <-stop:
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// Browse fills the terminal with the requests, those that wait for approval first, and answers the selected one
// on a key: a allows it once, t for a while and d denies it. q leaves, and Ctrl-C leaves with ErrInterrupted.
func Browse(ctx context.Context, source Source, in, out *os.File) error {
	saved, err := term.MakeRaw(int(in.Fd()))
	if err != nil {
		return err
	}
	out.WriteString(enterScreen)
	keys, stop, stopped := make(chan byte), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		readKeys(in, keys, stop)
	}()
	defer func() {
		close(stop)
		<-stopped
		out.WriteString(leaveScreen)
		term.Restore(int(in.Fd()), saved)
	}()

	var (
		b             browser
		due           time.Time
		key           byte
		width, height int
	)
	for {
		selected := ""
		switch key {
		case 'q':
			return nil
		case keyInterrupt:
			return ErrInterrupted
		case keyUp, 'k':
			b.move(-1)
		case keyDown, 'j':
			b.move(1)
		}
		if len(b.records) > 0 {
			selected = b.records[b.row].ID
		}
		if a, answering := answers[key]; answering && selected != "" {
			if err := source.Answer(ctx, selected, a.choice, a.minutes); err != nil {
				b.status, b.statusColor = err.Error(), red
			} else {
				b.status, b.statusColor, selected = a.done+": "+cells(b.records[b.row])[titleColumn], green, ""
			}
			due = time.Time{}
		}
		if !time.Now().Before(due) {
			due = time.Now().Add(pollEvery)
			records, err := source.Requests(ctx)
			if err != nil {
				b.status, b.statusColor = err.Error(), red
				records = b.records
			}
			if b.load(records, selected) {
				out.WriteString(bell)
			}
		}
		if w, h, err := term.GetSize(int(out.Fd())); err == nil {
			width, height = w, h
		}
		if _, err := out.Write(render(b.screen(width, height))); err != nil {
			return err
		}
		// A resized terminal is drawn again at the next tick.
		for key = 0; key == 0 && time.Now().Before(due); {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case pressed, open := <-keys:
				if !open {
					return io.ErrUnexpectedEOF
				}
				key = pressed
			case <-time.After(min(time.Until(due), resizeCheckEvery)):
				if w, h, err := term.GetSize(int(out.Fd())); err == nil && (w != width || h != height) {
					width, height = w, h
					if _, err := out.Write(render(b.screen(width, height))); err != nil {
						return err
					}
				}
			}
		}
	}
}
