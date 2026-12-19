// Package tunnel reaches a Perimeter through the system's OpenSSH as one of its identities: single requests to the
// agent API, and sessions that route a command's traffic through one SSH connection.
package tunnel

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/tinfoilsh/confidential-agent-monitor/client/agent"
)

const (
	sshProgram = "ssh"
	// endOfOptions separates the options of a command line from its arguments.
	endOfOptions = "--"
	// noControlSocket is what ssh -S takes for no shared connection.
	noControlSocket = "none"
	// sshConnectSeconds limits how long ssh waits for the Perimeter to accept a connection.
	sshConnectSeconds = 10
	agentPort         = "80"
	scratchPattern    = "perimeter-"
	plainScheme       = "http"

	headerContentType = "Content-Type"
	typeJSON          = "application/json"
)

// Client reaches the Perimeter with the system's ssh as the identity of an SSH host alias.
type Client struct {
	// SSHHost is the SSH host alias, never empty.
	SSHHost string
	// SSHConfig is the absolute path of an ssh_config, or "" for the user's own.
	SSHConfig string
	// Timeout limits one request.
	Timeout time.Duration
	// Env is this process's environment as "NAME=value", which the ssh processes and a session's command start from.
	Env []string

	// control is the socket of the open Session's SSH connection, which requests then share.
	control atomic.Pointer[string]
}

// ssh begins an ssh command of this client. master makes it the shared connection of a session.
func (c *Client) ssh(master bool) []string {
	command := []string{sshProgram, "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=" + strconv.Itoa(sshConnectSeconds),
		"-o", "StrictHostKeyChecking=yes", "-o", "PermitLocalCommand=no",
		"-o", "ForwardAgent=no", "-o", "ForwardX11=no"}
	if c.SSHConfig != "" {
		command = append(command, "-F", c.SSHConfig)
	}
	control, mode := noControlSocket, "ControlMaster=no"
	if socket := c.control.Load(); socket != nil {
		control = *socket
	}
	if master {
		mode = "ControlMaster=yes"
	}
	return append(command, "-S", control, "-o", mode)
}

// Call makes one HTTP request to the agent API through ssh -W and returns the body of an answer below status 300.
func (c *Client) Call(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, method, plainScheme+"://"+agent.Host+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set(headerContentType, typeJSON)
	request.Close = true
	command := append(c.ssh(false), "-o", "ClearAllForwardings=yes", "-W", net.JoinHostPort(agent.Host, agentPort), endOfOptions, c.SSHHost)
	status, content, err := c.exchange(ctx, command, request)
	if err != nil {
		return nil, err
	}
	if status >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("HTTP %d: %s", status, text(content))
	}
	return content, nil
}

// exchange writes request to the ssh command and reads the answer from it.
func (c *Client) exchange(ctx context.Context, command []string, request *http.Request) (int, []byte, error) {
	if ctx.Err() != nil {
		return 0, nil, context.Cause(ctx)
	}
	messages, err := scratch()
	if err != nil {
		return 0, nil, err
	}
	defer messages.Close()
	process := exec.Command(command[0], command[1:]...)
	process.Env, process.Stderr = c.Env, messages
	stdin, err := process.StdinPipe()
	if err != nil {
		return 0, nil, err
	}
	stdout, err := process.StdoutPipe()
	if err != nil {
		return 0, nil, err
	}
	if err := process.Start(); err != nil {
		return 0, nil, err
	}
	// Closing the pipe ends the read below even when a process that ssh started still holds its other end.
	kill := func() { process.Process.Kill(); stdout.Close() }
	var timedOut atomic.Bool
	timer := time.AfterFunc(c.Timeout, func() { timedOut.Store(true); kill() })
	defer timer.Stop()
	defer context.AfterFunc(ctx, kill)()

	status, content, failure := func() (int, []byte, error) {
		if err := request.Write(stdin); err != nil {
			return 0, nil, err
		}
		// stdin stays open until the answer is read: ssh passes its end on, which cancels the request at the
		// Perimeter, and ssh may wait for that end before it exits.
		response, err := http.ReadResponse(bufio.NewReader(stdout), request)
		if err != nil {
			return 0, nil, err
		}
		defer response.Body.Close()
		content, err := io.ReadAll(response.Body)
		return response.StatusCode, content, err
	}()
	if failure != nil {
		process.Process.Kill()
	}
	stdin.Close()
	process.Wait()
	timer.Stop()

	if timedOut.Load() && failure == nil {
		// The answer was read whole; only ssh outlived the time limit.
		return status, content, nil
	}
	if timedOut.Load() {
		return 0, nil, errors.New("request timed out; an action may have run. Inspect the browser before retrying")
	}
	if ctx.Err() != nil {
		return 0, nil, context.Cause(ctx)
	}
	detail := sshFailure(written(messages))
	if failure != nil {
		return 0, nil, fmt.Errorf("request to %s failed: %s", agent.Host, cmp.Or(detail, failure.Error()))
	}
	if code := returnCode(process.ProcessState); code != 0 {
		return 0, nil, fmt.Errorf("SSH connection failed: %s. Check the '%s' SSH configuration", cmp.Or(detail, strconv.Itoa(code)), c.SSHHost)
	}
	return status, content, nil
}

var (
	unresolved = regexp.MustCompile(`Could not resolve hostname (\S+): `)
	endsInPort = regexp.MustCompile(`:\d+$`)
)

// sshFailure adds advice to what ssh reported when the alias has a port in its HostName, which ssh reads as a part
// of the name.
func sshFailure(detail string) string {
	if match := unresolved.FindStringSubmatch(detail); match != nil && endsInPort.MatchString(match[1]) {
		if _, err := netip.ParseAddr(match[1]); err != nil {
			detail += "\nCheck your SSH alias: HostName must contain only the hostname; set Port separately." +
				"\nThe Perimeter defaults to SSH port 2223. Port 8080 is the owner web API."
		}
	}
	return detail
}

// scratch makes an unnamed file for what an ssh process reports. A pipe would wait for any process that outlives ssh
// and still holds it.
func scratch() (*os.File, error) {
	file, err := os.CreateTemp("", scratchPattern)
	if err == nil {
		os.Remove(file.Name())
	}
	return file, err
}

// written is the text in a scratch file.
func written(file *os.File) string {
	data, _ := io.ReadAll(io.NewSectionReader(file, 0, math.MaxInt64))
	return text(data)
}

// text is what a process or a server wrote, as a message.
func text(data []byte) string {
	return strings.TrimSpace(strings.ToValidUTF8(string(data), string(utf8.RuneError)))
}

// returnCode is how a process ended: its exit status, or the signal that ended it as a negative number.
func returnCode(state *os.ProcessState) int {
	if status, ok := state.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return -int(status.Signal())
	}
	return state.ExitCode()
}

// ended is the reason ctx ended when it has, and otherwise err.
func ended(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	return err
}
