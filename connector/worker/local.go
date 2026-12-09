package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"

	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
)

// Start hands the child its listener as its first extra file.
const listenerFD = 3

type Local struct {
	Command func(broker string) (*exec.Cmd, error)
	Limits  Limits
}

func unixDial(socket string) dialFunc {
	return func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}
}

func (m *Local) Start(ctx context.Context, config []byte, broker http.Handler) (Endpoint, error) {
	if err := ctx.Err(); err != nil {
		return Endpoint{}, err
	}
	directory, err := os.MkdirTemp("", "monitor-worker-")
	if err != nil {
		return Endpoint{}, err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(directory)
		}
	}()
	apiPath, brokerPath := filepath.Join(directory, "api.sock"), filepath.Join(directory, "broker.sock")
	api, err := net.ListenUnix("unix", &net.UnixAddr{Name: apiPath, Net: "unix"})
	if err != nil {
		return Endpoint{}, err
	}
	api.SetUnlinkOnClose(false)
	defer api.Close()
	file, err := api.File()
	if err != nil {
		return Endpoint{}, err
	}
	defer file.Close()
	bl, err := net.Listen("unix", brokerPath)
	if err != nil {
		return Endpoint{}, err
	}
	cmd, err := m.Command(brokerPath)
	if err != nil {
		bl.Close()
		return Endpoint{}, err
	}
	childCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	brokerDone := make(chan struct{})
	go func() { defer close(brokerDone); serveRPC(childCtx, bl, broker, m.Limits) }()
	cmd.Stdin = bytes.NewReader(config)
	cmd.ExtraFiles = []*os.File{file}
	if err := cmd.Start(); err != nil {
		cancel()
		bl.Close()
		<-brokerDone
		return Endpoint{}, errors.New("could not start connector worker sandbox")
	}
	done := make(chan struct{})
	var exit error
	c := Endpoint{Context: childCtx, Dial: unixDial(apiPath), Wait: func() error { <-done; return exit }, Close: sync.OnceFunc(func() {
		cancel()
		cmd.Process.Kill()
		bl.Close()
	})}
	go func() {
		exit = cmd.Wait()
		c.Close()
		<-brokerDone
		os.RemoveAll(directory)
		close(done)
	}()
	ok = true
	return c, nil
}

// ServeLocal makes this process the kernel's first choice to kill when memory runs out, then serves one connector.
func ServeLocal(ctx context.Context, factory func(ctx context.Context, data json.RawMessage, host Host) (connector.Instance, error), broker string, limits Limits) error {
	if err := os.WriteFile("/proc/self/oom_score_adj", []byte("1000"), 0); err != nil {
		return err
	}
	file := os.NewFile(listenerFD, "connector-listener")
	ln, err := net.FileListener(file)
	file.Close()
	if err != nil {
		return err
	}
	return Serve(ctx, factory, os.Stdin, ln, unixDial(broker), limits)
}
