package bunker

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	vsockTimeout = 5 * time.Second
	// Firecracker's handshake on its vsock socket: the request for a guest port, and the answer that names the host
	// port it assigned. No more than vsockReply bytes of an answer are read.
	vsockRequest  = "CONNECT %d\n"
	vsockAccepted = "OK "
	vsockLineEnd  = "\n"
	vsockReply    = 64
	decimal       = 10
	portBits      = 32
)

// stream is one side of a relayed connection.
type stream interface {
	io.ReadWriteCloser
	// CloseWrite tells the peer that no more data follows, and leaves the other direction open.
	CloseWrite() error
}

// relay copies between two connections until both directions have ended, passing each side's end of data on to the
// other. It closes both.
func relay(left, right stream) {
	defer left.Close()
	defer right.Close()
	directions := [][2]stream{{left, right}, {right, left}}
	done := make(chan error, len(directions))
	for _, pair := range directions {
		go func() {
			_, err := io.Copy(pair[1], pair[0])
			pair[1].CloseWrite()
			done <- err
		}()
	}
	// A failure in one direction ends the other too, when the connections close.
	if <-done == nil {
		<-done
	}
}

// connectVsock opens a stream to a port of the guest through Firecracker's vsock socket at path.
func connectVsock(path string, port int, timeout time.Duration) (*net.UnixConn, error) {
	connection, err := net.DialTimeout("unix", path, timeout)
	if err != nil {
		return nil, err
	}
	guest := connection.(*net.UnixConn)
	guest.SetDeadline(time.Now().Add(timeout))
	_, err = fmt.Fprintf(guest, vsockRequest, port)
	// Read no further than the line: what follows belongs to the guest's service.
	var line []byte
	for next := make([]byte, 1); err == nil && len(line) < vsockReply && !strings.HasSuffix(string(line), vsockLineEnd); {
		if _, err = guest.Read(next); err == nil {
			line = append(line, next[0])
		}
	}
	assigned, accepted := strings.CutPrefix(string(line), vsockAccepted)
	assigned, ended := strings.CutSuffix(assigned, vsockLineEnd)
	if _, err := strconv.ParseUint(assigned, decimal, portBits); !accepted || !ended || err != nil {
		guest.Close()
		return nil, errors.New("guest vsock service is not ready")
	}
	guest.SetDeadline(time.Time{})
	return guest, nil
}

// VsockConnect is the hidden command perimeter _vm-connect SOCKET, which ssh runs to reach a Firecracker guest: it
// joins in and out to the guest's sshd over Firecracker's vsock socket at path, until the guest ends the connection.
func VsockConnect(path string, in io.Reader, out io.Writer) error {
	guest, err := connectVsock(path, sshPort, vsockTimeout)
	if err != nil {
		return err
	}
	defer guest.Close()
	go func() {
		io.Copy(guest, in)
		guest.CloseWrite()
	}()
	_, err = io.Copy(out, guest)
	return err
}
