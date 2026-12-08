package sealedlog

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

const segmentTimeFormat = "20060102T150405.000000000Z"

type Storage struct {
	Write func(ctx context.Context, key string, data []byte) error
	Read  func(ctx context.Context, key string) ([]byte, error)
	List  func(ctx context.Context, prefix, delimiter string) ([]string, error)
}

type Limits struct {
	FlushInterval, WriteTimeout time.Duration
	SegmentBytes, MaxBacklog    int
	PageRecords                 int
}

type Log struct {
	storage  Storage
	prefix   string
	limits   Limits
	seal     func(name string, plain []byte) []byte
	open     func(name string, sealed []byte) ([]byte, error)
	failed   func(error)
	flushing sync.Mutex
	mu       sync.Mutex
	unsaved  []*segment
}

// A segment is named when it opens, so a line can be found before it is saved; a flush closes it to further lines.
type segment struct {
	key    string
	data   []byte
	closed bool
}

func New(storage Storage, prefix string, limits Limits, seal func(name string, plain []byte) []byte, open func(name string, sealed []byte) ([]byte, error), failed func(error)) *Log {
	return &Log{storage: storage, prefix: prefix, limits: limits, seal: seal, open: open, failed: failed}
}

// Append returns the segment that holds the line.
func (l *Log) Append(line []byte) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.unsaved) == 0 || l.unsaved[len(l.unsaved)-1].closed || len(l.unsaved[len(l.unsaved)-1].data) >= l.limits.SegmentBytes {
		l.unsaved = append(l.unsaved, &segment{key: l.prefix + time.Now().UTC().Format(segmentTimeFormat) + "-" + rand.Text()})
	}
	s := l.unsaved[len(l.unsaved)-1]
	s.data = append(append(s.data, line...), '\n')
	if len(s.data) >= l.limits.SegmentBytes {
		go l.Flush()
	}
	return strings.TrimPrefix(s.key, l.prefix)
}

func (l *Log) Backlogged() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	backlog := 0
	for _, s := range l.unsaved {
		backlog += len(s.data)
	}
	return backlog >= l.limits.MaxBacklog
}

// Flush saves segments oldest first and stops at a failure, so every unsaved segment is newer than every saved one.
func (l *Log) Flush() {
	l.flushing.Lock()
	defer l.flushing.Unlock()
	l.mu.Lock()
	segments := slices.Clone(l.unsaved)
	for _, s := range segments {
		s.closed = true
	}
	l.mu.Unlock()
	for _, s := range segments {
		var compressed bytes.Buffer
		w := gzip.NewWriter(&compressed)
		w.Write(s.data)
		w.Close()
		ctx, cancel := context.WithTimeout(context.Background(), l.limits.WriteTimeout)
		err := l.storage.Write(ctx, s.key, l.seal(s.key, compressed.Bytes()))
		cancel()
		if err != nil {
			l.failed(err)
			return
		}
		l.mu.Lock()
		l.unsaved = slices.DeleteFunc(l.unsaved, func(u *segment) bool { return u == s })
		l.mu.Unlock()
	}
}

func (l *Log) unsavedLines() map[string][][]byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	lines := make(map[string][][]byte, len(l.unsaved))
	for _, s := range l.unsaved {
		lines[s.key] = splitLines(s.data)
	}
	return lines
}

func (l *Log) Run(ctx context.Context) {
	ticker := time.NewTicker(l.limits.FlushInterval)
	defer ticker.Stop()
	defer l.Flush()
	for {
		select {
		case <-ticker.C:
			l.Flush()
		case <-ctx.Done():
			return
		}
	}
}

func (l *Log) Page(ctx context.Context, before string, visit func(segment string, line []byte) bool) (string, error) {
	before = l.prefix + before
	unsaved := l.unsavedLines()
	next, kept := "", 0
	page := func(key string, read func() ([][]byte, error)) (full bool, err error) {
		if kept >= l.limits.PageRecords {
			return true, nil
		}
		if before != l.prefix && key >= before {
			return false, nil
		}
		lines, err := read()
		if err != nil {
			return false, err
		}
		next = strings.TrimPrefix(key, l.prefix)
		for _, line := range slices.Backward(lines) {
			if visit(next, line) {
				kept++
			}
		}
		return false, nil
	}
	for _, key := range slices.Backward(slices.Sorted(maps.Keys(unsaved))) {
		if full, _ := page(key, func() ([][]byte, error) { return unsaved[key], nil }); full {
			return next, nil
		}
	}
	days, err := l.storage.List(ctx, l.prefix, "T")
	if err != nil {
		return "", err
	}
	for _, day := range slices.Backward(days) {
		if before != l.prefix && day > before {
			continue
		}
		segments, err := l.storage.List(ctx, day, "")
		if err != nil {
			return "", err
		}
		for _, key := range slices.Backward(segments) {
			if unsaved[key] != nil {
				continue
			}
			full, err := page(key, func() ([][]byte, error) { return l.readObject(ctx, key) })
			if full || err != nil {
				return next, err
			}
		}
	}
	return "", nil
}

func (l *Log) Read(ctx context.Context, name string) ([][]byte, error) {
	key := l.prefix + name
	l.mu.Lock()
	i := slices.IndexFunc(l.unsaved, func(s *segment) bool { return s.key == key })
	var data []byte
	if i >= 0 {
		data = l.unsaved[i].data
	}
	l.mu.Unlock()
	if i >= 0 {
		return splitLines(data), nil
	}
	return l.readObject(ctx, key)
}

func (l *Log) readObject(ctx context.Context, key string) ([][]byte, error) {
	raw, err := l.storage.Read(ctx, key)
	if err == nil {
		raw, err = l.open(key, raw)
	}
	var plain *gzip.Reader
	if err == nil {
		plain, err = gzip.NewReader(bytes.NewReader(raw))
	}
	if err != nil {
		return nil, err
	}
	defer plain.Close()
	records, err := io.ReadAll(plain)
	if err != nil {
		return nil, err
	}
	return splitLines(records), nil
}

func splitLines(data []byte) [][]byte {
	return bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
}
