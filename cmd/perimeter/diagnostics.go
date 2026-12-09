package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/connector/worker"
	"github.com/tinfoilsh/confidential-agent-monitor/core"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
)

const (
	maxLogLines     = 2000
	maxLogBytes     = 512 << 10
	maxLogLineBytes = 4 << 10
	logTimeFormat   = "2006/01/02 15:04:05 "
	cgroupRoot      = "/sys/fs/cgroup"
)

var started = time.Now()

// The latest log lines stay in memory only; nothing here is stored.
var recentLog = new(logRing)

type logLine struct {
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

type logRing struct {
	mu    sync.Mutex
	lines []logLine
	bytes int
}

// Write takes one line from the log package and writes it to stderr with the timestamp the standard flags gave it.
func (r *logRing) Write(p []byte) (int, error) {
	now := time.Now()
	_, err := os.Stderr.Write(append(now.AppendFormat(nil, logTimeFormat), p...))
	text := strings.TrimSuffix(string(p[:min(len(p), maxLogLineBytes)]), "\n")
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, logLine{now.UTC(), text})
	r.bytes += len(text)
	for len(r.lines) > maxLogLines || r.bytes > maxLogBytes {
		r.bytes -= len(r.lines[0].Text)
		r.lines[0] = logLine{}
		r.lines = r.lines[1:]
	}
	return len(p), err
}

func (r *logRing) snapshot() []logLine {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]logLine{}, r.lines...)
}

type connectorRun struct {
	since time.Time
	pid   int
	exits int
}

// Since the Perimeter started: when each connection last changed state, its worker, and how often that worker exited on its own.
type connectorRuns struct {
	mu   sync.Mutex
	runs map[string]connectorRun
}

func (c *connectorRuns) update(name string, fn func(*connectorRun)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.runs == nil {
		c.runs = map[string]connectorRun{}
	}
	run := c.runs[name]
	fn(&run)
	c.runs[name] = run
}

func (c *connectorRuns) snapshot() map[string]connectorRun {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.runs)
}

// Called as a connection is staged; its state changes again once the opener returns.
func (c *connectorRuns) observe(name string, open core.Opener) core.Opener {
	c.update(name, func(r *connectorRun) { r.since = time.Now() })
	return func(ctx context.Context) (connector.Instance, error) {
		i, err := open(ctx)
		c.update(name, func(r *connectorRun) { r.since = time.Now() })
		return i, err
	}
}

type startWorker = func(ctx context.Context, config []byte, broker http.Handler) (worker.Endpoint, error)

func (c *connectorRuns) track(name string, start startWorker) startWorker {
	return func(ctx context.Context, config []byte, broker http.Handler) (worker.Endpoint, error) {
		e, err := start(ctx, config, broker)
		if err != nil {
			return e, err
		}
		c.update(name, func(r *connectorRun) { r.pid = e.Pid })
		go func() {
			<-e.Done
			cause := context.Cause(e.Context)
			closed := errors.Is(cause, context.Canceled)
			c.update(name, func(r *connectorRun) {
				if r.pid == e.Pid {
					r.pid = 0
				}
				if !closed {
					r.since = time.Now()
					r.exits++
				}
			})
			if !closed {
				log.Printf("connection %s: %v", name, cause)
			}
		}()
		return e, nil
	}
}

type diagnosticsView struct {
	Go          string             `json:"go"`
	Build       string             `json:"build"`
	Started     time.Time          `json:"started"`
	Now         time.Time          `json:"now"`
	Memory      memoryView         `json:"memory"`
	Workers     []workerView       `json:"workers"`
	Connections []connectionHealth `json:"connections"`
	Log         []logLine          `json:"log"`
}

type memoryView struct {
	HeapInuse uint64      `json:"heap_inuse"`
	Sys       uint64      `json:"sys"`
	RSS       uint64      `json:"rss,omitempty"`
	Cgroup    *cgroupView `json:"cgroup,omitempty"`
}

// Max is null when the cgroup has no limit.
type cgroupView struct {
	Current uint64  `json:"current"`
	Max     *uint64 `json:"max"`
	OOM     uint64  `json:"oom"`
	OOMKill uint64  `json:"oom_kill"`
}

type workerView struct {
	Connection string `json:"connection"`
	PID        int    `json:"pid,omitempty"`
	RSS        uint64 `json:"rss,omitempty"`
	Exits      int    `json:"exits"`
}

type connectionHealth struct {
	Name  string     `json:"name"`
	State core.State `json:"state"`
	Error string     `json:"error,omitempty"`
	Since time.Time  `json:"since,omitzero"`
}

// The SHA-256 of the running executable names its build, since the image builds it without version stamps.
var build = sync.OnceValue(func() string {
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
})

func (s *state) diagnostics() diagnosticsView {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	v := diagnosticsView{Go: runtime.Version(), Build: build(), Started: started.UTC(), Now: time.Now().UTC(),
		Memory:  memoryView{HeapInuse: mem.HeapInuse, Sys: mem.Sys, RSS: readCounters("/proc/self/status")["VmRSS"], Cgroup: readCgroup()},
		Workers: []workerView{}, Connections: []connectionHealth{}, Log: recentLog.snapshot()}
	statuses, runs := s.table.Connections(), s.connectors.snapshot()
	var rss func(pid int) uint64
	for _, name := range slices.Sorted(maps.Keys(statuses)) {
		status, run := statuses[name], runs[name]
		v.Connections = append(v.Connections, connectionHealth{Name: name, State: status.State, Error: status.Error, Since: run.since.UTC()})
		if run.pid == 0 && run.exits == 0 {
			continue
		}
		if rss == nil {
			rss = processTreeRSS()
		}
		v.Workers = append(v.Workers, workerView{Connection: name, PID: run.pid, RSS: rss(run.pid), Exits: run.exits})
	}
	return v
}

// Lines of "name value" or "name: value kB", as /proc and cgroup files write them.
func readCounters(path string) map[string]uint64 {
	counters := map[string]uint64{}
	raw, err := os.ReadFile(path)
	if err != nil {
		return counters
	}
	for line := range strings.Lines(string(raw)) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		n, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		if len(fields) > 2 && fields[2] == "kB" {
			n <<= 10
		}
		counters[strings.TrimSuffix(fields[0], ":")] = n
	}
	return counters
}

func readNumber(path string) (uint64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
}

func readCgroup() *cgroupView {
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return nil
	}
	var dir string
	for line := range strings.Lines(string(raw)) {
		if path, unified := strings.CutPrefix(strings.TrimSpace(line), "0::"); unified {
			dir = filepath.Join(cgroupRoot, path)
		}
	}
	current, err := readNumber(filepath.Join(dir, "memory.current"))
	if dir == "" || err != nil {
		return nil
	}
	c := &cgroupView{Current: current}
	if limit, err := readNumber(filepath.Join(dir, "memory.max")); err == nil {
		c.Max = &limit
	}
	events := readCounters(filepath.Join(dir, "memory.events"))
	c.OOM, c.OOMKill = events["oom"], events["oom_kill"]
	return c
}

// A worker is its sandbox's whole process tree, whose root the Perimeter started.
func processTreeRSS() func(pid int) uint64 {
	rss, children := map[int]uint64{}, map[int][]int{}
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		status := readCounters(filepath.Join("/proc", e.Name(), "status"))
		rss[pid] = status["VmRSS"]
		parent := int(status["PPid"])
		children[parent] = append(children[parent], pid)
	}
	var total func(pid int) uint64
	total = func(pid int) uint64 {
		sum := rss[pid]
		for _, child := range children[pid] {
			sum += total(child)
		}
		return sum
	}
	return func(pid int) uint64 {
		if pid == 0 {
			return 0
		}
		return total(pid)
	}
}
