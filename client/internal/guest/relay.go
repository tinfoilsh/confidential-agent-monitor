//go:build linux

package guest

import (
	"errors"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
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

// serve relays each connection that accept returns to one that connect opens, limit of them at a time; it turns the
// others away. It ends when the listener is closed.
func serve(limit int, accept, connect func() (stream, error)) {
	slots := make(chan struct{}, limit)
	for {
		client, err := accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(acceptPause)
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				peer, err := connect()
				if err != nil {
					client.Close()
					return
				}
				relay(client, peer)
			}()
		default:
			client.Close()
		}
	}
}

// accepted is a connection of the net package as a stream.
func accepted(connection net.Conn, err error) (stream, error) {
	if err != nil {
		return nil, err
	}
	return connection.(stream), nil
}

func dial(network, address string) func() (stream, error) {
	return func() (stream, error) {
		return accepted(net.DialTimeout(network, address, connectTimeout))
	}
}

// socket is a connected stream socket of a family that the net package does not know.
type socket struct{ file *os.File }

func (s socket) Read(data []byte) (int, error)  { return s.file.Read(data) }
func (s socket) Write(data []byte) (int, error) { return s.file.Write(data) }
func (s socket) Close() error                   { return s.file.Close() }

func (s socket) CloseWrite() error {
	connection, err := s.file.SyscallConn()
	if err != nil {
		return err
	}
	if failure := connection.Control(func(fd uintptr) { err = unix.Shutdown(int(fd), unix.SHUT_WR) }); failure != nil {
		return failure
	}
	return err
}

// listenVsock listens on a vsock port of this machine and returns how to accept its connections.
func listenVsock(port uint32) (accept func() (stream, error), err error) {
	listener, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err = unix.Bind(listener, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: port}); err == nil {
		err = unix.Listen(listener, listenBacklog)
	}
	if err != nil {
		unix.Close(listener)
		return nil, err
	}
	return func() (stream, error) {
		for {
			// A descriptor that does not block lets a relay's reads end when the connection is closed.
			connection, _, err := unix.Accept4(listener, unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				return nil, err
			}
			return socket{os.NewFile(uintptr(connection), vsockName)}, nil
		}
	}, nil
}
