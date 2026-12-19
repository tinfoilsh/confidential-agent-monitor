package bunker

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	exportTimeout = 300 * time.Second
	exportPoll    = 200 * time.Millisecond
	exportExit    = 10 * time.Second
	exportPrefix  = ".perimeter-export-"
	// An archive may be this many times the size of the bunker's disk.
	exportDisks = 2
	// The shell's name for the home directory at the start of a path.
	homePath = "~"
)

// save copies an archive of at most limit bytes to output.
func save(output io.Writer, archive io.Reader, limit int64) error {
	written, err := io.Copy(output, io.LimitReader(archive, limit+1))
	if err == nil && written > limit {
		err = errors.New("workspace export exceeds twice the bunker disk size")
	}
	return err
}

// Export saves the guest's workspace as a new tar file at destination. The archive is opaque: guest paths are never
// extracted on the host.
func (b *Bunker) Export(ctx context.Context, destination string) error {
	if home, set := b.host.variable(homeVariable); set && (destination == homePath || strings.HasPrefix(destination, homePath+string(filepath.Separator))) {
		destination = filepath.Join(home, strings.TrimPrefix(destination, homePath))
	}
	destination, err := filepath.Abs(destination)
	if err != nil {
		return err
	}
	if _, err := os.Stat(destination); err == nil {
		return errors.New("export destination already exists; choose a new file")
	}
	output, err := os.CreateTemp(filepath.Dir(destination), exportPrefix)
	if err != nil {
		return err
	}
	defer os.Remove(output.Name())
	defer output.Close()
	ctx, cancel := context.WithTimeoutCause(ctx, exportTimeout, errors.New("workspace export timed out"))
	defer cancel()
	command := b.host.command(ctx, b.Exec([]string{tarProgram, "-C", guestWorkspace, "-cf", "-", wholeDirectory}, false))
	command.Stderr = os.Stderr
	archive, err := command.StdoutPipe()
	if err != nil {
		return err
	}
	if err := command.Start(); err != nil {
		return err
	}
	copied := make(chan error, 1)
	go func() { copied <- save(output, archive, exportDisks*int64(b.settings.disk())*gibibyte) }()
	poll := time.NewTicker(exportPoll)
	defer poll.Stop()
	var failure error
	for copying := true; copying; {
		select {
		case failure = <-copied:
			copying = false
		case <-poll.C:
			failure = b.Check()
		case <-ctx.Done():
			failure = context.Cause(ctx)
		}
		if failure != nil {
			command.Process.Kill()
			if copying {
				// Closing the archive ends the copy at once, even while another process holds it open.
				archive.Close()
				<-copied
				copying = false
			}
		}
	}
	exit := time.AfterFunc(exportExit, func() { command.Process.Kill() })
	status := command.Wait()
	exit.Stop()
	switch {
	case failure != nil:
		return failure
	case ctx.Err() != nil:
		return context.Cause(ctx)
	case status != nil:
		return errors.New("guest could not export its workspace")
	}
	if err := output.Close(); err != nil {
		return err
	}
	// Linking fails if another writer has created the destination.
	return os.Link(output.Name(), destination)
}
