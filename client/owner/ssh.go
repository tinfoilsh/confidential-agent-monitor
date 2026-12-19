package owner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// Host names the owner API on an owner channel.
	Host = "owner.perimeter"
	// panelAddress is where a local panel listens.
	panelAddress = "127.0.0.1"

	sshChannel           = "tinfoil-owner-http-v1"
	sshGenerationRequest = "tinfoil-owner-generation-v1"
	connectTimeout       = 30 * time.Second
	tokenBytes           = 32
	// A relayed bunker attestation is up to 32 MiB before base64 and JSON.
	maxSSHReplySize = 48 << 20
)

// Generations keeps the newest generation of its state that a Perimeter has shown this device, so that the Perimeter
// cannot later serve an older one.
type Generations interface {
	Generation() (uint64, error)
	// Advance saves generation unless a newer one is already saved.
	Advance(generation uint64) error
}

type channelOptions struct {
	Host       string
	Token      string
	Generation uint64
}

// Connect authenticates only against hostKey, which the caller has verified: there is no fallback to another key.
func Connect(conn net.Conn, host string, hostKey ssh.PublicKey, signer ssh.Signer, user string) (*ssh.Client, error) {
	// SSH-forwarded connections do not implement SetDeadline.
	timer := time.AfterFunc(connectTimeout, func() { conn.Close() })
	defer timer.Stop()
	c, channels, requests, err := ssh.NewClientConn(conn, host, &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.FixedHostKey(hostKey),
	})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("owner SSH: %w", err)
	}
	return ssh.NewClient(c, channels, requests), nil
}

// NewToken makes the secret that one owner channel's requests carry.
func NewToken() string {
	token := make([]byte, tokenBytes)
	rand.Read(token)
	return base64.RawURLEncoding.EncodeToString(token)
}

// OpenChannel opens an HTTP stream to host: Host for the owner API, or the loopback address of a local panel. The
// Perimeter refuses it when its state is older than the saved generation, and has each newer one saved first.
func OpenChannel(client *ssh.Client, generations Generations, host, token string) (ssh.Channel, error) {
	minimum, err := generations.Generation()
	if err != nil {
		return nil, err
	}
	ch, requests, err := client.OpenChannel(sshChannel, ssh.Marshal(channelOptions{host, token, minimum}))
	if err != nil {
		return nil, err
	}
	go func() {
		for request := range requests {
			var message struct{ Generation uint64 }
			ok := request.Type == sshGenerationRequest && request.WantReply && ssh.Unmarshal(request.Payload, &message) == nil && message.Generation >= minimum
			if ok {
				ok = generations.Advance(message.Generation) == nil
			}
			request.Reply(ok, nil)
			if !ok {
				ch.Close()
				return
			}
		}
	}()
	return ch, nil
}

type sshCaller struct {
	client      *ssh.Client
	generations Generations
}

// OverSSH calls the owner API over client, one owner channel for each call.
func OverSSH(client *ssh.Client, generations Generations) Caller {
	return sshCaller{client, generations}
}

func (c sshCaller) Call(ctx context.Context, method, path string, input, out any) error {
	var data []byte
	if input != nil {
		var err error
		if data, err = json.Marshal(input); err != nil {
			return err
		}
		// An unlock carries the storage key.
		defer clear(data)
	}
	token := NewToken()
	ch, err := c.open(ctx, token)
	if err != nil {
		return err
	}
	defer ch.Close()
	stop := context.AfterFunc(ctx, func() { ch.Close() })
	defer stop()
	req, err := http.NewRequest(method, "http://"+Host+"/api"+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(sessionHeader, token)
	// A call that its context ended fails with the context's cause, and not only with the closed channel's error.
	ended := func(err error) error {
		if cause := context.Cause(ctx); cause != nil {
			return errors.Join(cause, err)
		}
		return err
	}
	if err := req.Write(ch); err != nil {
		return ended(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(ch), req)
	if err != nil {
		return ended(err)
	}
	defer resp.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(resp.Body, maxSSHReplySize+1))
	if err != nil {
		return ended(err)
	}
	if len(reply) > maxSSHReplySize {
		return errors.New("Perimeter response is too large")
	}
	if resp.StatusCode != http.StatusOK {
		return &StatusError{resp.StatusCode, reply}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(reply, out)
}

// open is OpenChannel for the owner API that gives up when ctx ends. A channel that opens after that is closed.
func (c sshCaller) open(ctx context.Context, token string) (ssh.Channel, error) {
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	type opened struct {
		channel ssh.Channel
		err     error
	}
	result := make(chan opened, 1)
	go func() {
		channel, err := OpenChannel(c.client, c.generations, Host, token)
		result <- opened{channel, err}
	}()
	select {
	case o := <-result:
		return o.channel, o.err
	case <-ctx.Done():
		go func() {
			if o := <-result; o.err == nil {
				o.channel.Close()
			}
		}()
		return nil, context.Cause(ctx)
	}
}

// ForwardPanel serves the Perimeter's console on listener until ctx ends or client closes. token is the session the
// console's requests must carry.
func ForwardPanel(ctx context.Context, client *ssh.Client, generations Generations, listener net.Listener, token string) error {
	if address, ok := listener.Addr().(*net.TCPAddr); !ok || !address.IP.Equal(net.ParseIP(panelAddress)) {
		return errors.New("the panel must listen on " + panelAddress + ", the only address the Perimeter serves it for")
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() { client.Wait(); stop() }()
	go func() { <-ctx.Done(); listener.Close(); client.Close() }()
	for {
		local, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			defer local.Close()
			stop := context.AfterFunc(ctx, func() { local.Close() })
			defer stop()
			remote, err := OpenChannel(client, generations, listener.Addr().String(), token)
			if err != nil {
				return
			}
			defer remote.Close()
			done := make(chan struct{})
			go func() { io.Copy(remote, local); remote.CloseWrite(); close(done) }()
			io.Copy(local, remote)
			local.Close()
			remote.Close()
			<-done
		}()
	}
}

// SameHostKey reports whether reported, the host key a Perimeter's API names, is the one its connection was verified
// against.
func SameHostKey(reported string, verified ssh.PublicKey) bool {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(reported))
	return err == nil && bytes.Equal(key.Marshal(), verified.Marshal())
}
