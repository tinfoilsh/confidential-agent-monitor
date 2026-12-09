package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"log"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/core/sealedlog"
)

const (
	// The last report of the running process. After a restart it is the only trace of the process before.
	runObject   = "diagnostics/run"
	runInterval = time.Minute
	runTimeout  = 10 * time.Second
)

var processStarted = time.Now().UTC()

type memoryReport struct {
	// What the machine has and what it could still hand out, from /proc/meminfo; zero where that is unreadable.
	TotalBytes     uint64 `json:"total_bytes"`
	AvailableBytes uint64 `json:"available_bytes"`
	// What this process holds from the operating system, workers excluded.
	ProcessBytes uint64 `json:"process_bytes"`
	Connections  int    `json:"connections"`
}

type runReport struct {
	Started time.Time    `json:"started"`
	Seen    time.Time    `json:"seen"`
	Memory  memoryReport `json:"memory"`
	// Set by an orderly shutdown. A report without it is from a process that was killed or crashed after Seen.
	Stopped bool `json:"stopped,omitempty"`
}

type processView struct {
	Started time.Time    `json:"started"`
	Memory  memoryReport `json:"memory"`
	// The process that last unlocked this state before this one, if it left a report.
	Previous *runReport `json:"previous,omitempty"`
}

func parseMeminfo(raw []byte) (total, available uint64) {
	for scanner := bufio.NewScanner(bytes.NewReader(raw)); scanner.Scan(); {
		name, rest, _ := strings.Cut(scanner.Text(), ":")
		kib, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimSpace(rest), " kB"), 10, 64)
		if err != nil {
			continue
		}
		switch name {
		case "MemTotal":
			total = kib << 10
		case "MemAvailable":
			available = kib << 10
		}
	}
	return total, available
}

func measureMemory(connections int) memoryReport {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	m := memoryReport{ProcessBytes: stats.Sys - stats.HeapReleased, Connections: connections}
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		m.TotalBytes, m.AvailableBytes = parseMeminfo(raw)
	}
	return m
}

func (s *state) process() processView {
	return processView{Started: processStarted, Memory: measureMemory(len(s.table.Connections())), Previous: s.previousRun.Load()}
}

func (s *state) saveRun(sealer sealedlog.Sealer, stopped bool) {
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	raw, err := json.Marshal(runReport{Started: processStarted, Seen: time.Now().UTC(), Memory: measureMemory(len(s.table.Connections())), Stopped: stopped})
	if err == nil {
		err = s.bucket.WriteAll(ctx, runObject, sealer.Seal(runObject, raw), nil)
	}
	if err != nil {
		log.Printf("run report: %v", err)
	}
}

// reportRuns keeps what the process before this one last reported, then reports this one until it stops.
func (s *state) reportRuns(ctx context.Context, sealer sealedlog.Sealer) {
	if sealed, err := s.bucket.ReadAll(ctx, runObject); err == nil {
		var previous runReport
		if raw, err := sealer.Open(runObject, sealed); err != nil {
			log.Printf("previous run report: %v", err)
		} else if err := json.Unmarshal(raw, &previous); err != nil {
			log.Printf("previous run report: %v", err)
		} else if !previous.Started.Equal(processStarted) {
			s.previousRun.Store(&previous)
			if !previous.Stopped {
				log.Printf("the previous process started %s and was last seen %s with %d of %d bytes available; it did not shut down",
					previous.Started.Format(time.RFC3339), previous.Seen.Format(time.RFC3339), previous.Memory.AvailableBytes, previous.Memory.TotalBytes)
			}
		}
	}
	s.saveRun(sealer, false)
	s.flushing.Go(func() {
		ticker := time.NewTicker(runInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				s.saveRun(sealer, false)
			case <-s.life.Done():
				s.saveRun(sealer, true)
				return
			}
		}
	})
}
