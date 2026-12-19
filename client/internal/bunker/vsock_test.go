package bunker

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// vsockServer stands for Firecracker's vsock socket: it answers each connection's request with reply and then lets
// serve speak for the guest.
func vsockServer(t *testing.T, reply string, serve func(request string, guest net.Conn)) string {
	t.Helper()
	path := filepath.Join(shortDir(t), "vsock")
	server, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	go func() {
		for {
			connection, err := server.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				request, _ := bufio.NewReader(io.LimitReader(connection, int64(len("CONNECT 22\n")))).ReadString('\n')
				io.WriteString(connection, reply)
				if serve != nil {
					serve(request, connection)
				}
			}()
		}
	}()
	return path
}

func TestVsockConnectJoinsSSHToTheGuest(t *testing.T) {
	requests, heard := make(chan string, 1), make(chan string, 1)
	// The guest's banner arrives with Firecracker's answer, and its reply only after the client has finished speaking.
	path := vsockServer(t, "OK 1073741824\nSSH-2.0-guest\r\n", func(request string, guest net.Conn) {
		requests <- request
		said, _ := io.ReadAll(guest)
		heard <- string(said)
		io.WriteString(guest, "goodbye")
	})
	var out bytes.Buffer
	if err := VsockConnect(path, strings.NewReader("SSH-2.0-host\r\n"), &out); err != nil {
		t.Fatal(err)
	}
	if request := <-requests; request != "CONNECT 22\n" {
		t.Fatalf("request = %q", request)
	}
	if said := <-heard; said != "SSH-2.0-host\r\n" {
		t.Fatalf("the guest heard %q", said)
	}
	if out.String() != "SSH-2.0-guest\r\ngoodbye" {
		t.Fatalf("the guest said %q", out.String())
	}
}

func TestVsockConnectNeedsTheGuestsService(t *testing.T) {
	for _, reply := range []string{"", "FAIL\n", "OK \n", "OK 12x\n", "OK 12", "ok 12\n", "OK 12\r\n", strings.Repeat("OK 1", 20) + "\n"} {
		path := vsockServer(t, reply, nil)
		err := VsockConnect(path, strings.NewReader(""), io.Discard)
		if err == nil || err.Error() != "guest vsock service is not ready" {
			t.Errorf("reply %q: %v", reply, err)
		}
	}
	if err := VsockConnect(filepath.Join(t.TempDir(), "absent"), strings.NewReader(""), io.Discard); err == nil {
		t.Fatal("connected without a socket")
	}

	// A hypervisor that accepts and says nothing is given up on.
	silent := vsockServer(t, "", func(string, net.Conn) { time.Sleep(time.Second) })
	if _, err := connectVsock(silent, sshPort, 100*time.Millisecond); err == nil || err.Error() != "guest vsock service is not ready" {
		t.Fatalf("silent hypervisor: %v", err)
	}
}
