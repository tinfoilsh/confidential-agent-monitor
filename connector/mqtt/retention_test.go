package mqtt_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eclipse/paho.mqtt.golang/packets"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/mqtt"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector/connectortest"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
)

var commands = []string{
	"subscribe a 0", "subscribe a 1", "subscribe a 2", "subscribe b 1", "unsubscribe a",
	"publish a 0", "publish a 1", "publish a 2", "publish b 2", "pubrel",
	"deliver a 1", "deliver b 2", "publish refused 0",
}

func command(name string) byte { return byte(slices.Index(commands, name)) }

// hooked checks each Write before it happens, and passes what it finds to failed once the Write succeeds.
type hooked struct {
	net.Conn
	check  func([]byte) error
	failed func(error)
}

func (h *hooked) Write(p []byte) (int, error) {
	problem := h.check(p)
	n, err := h.Conn.Write(p)
	if err == nil && problem != nil {
		h.failed(problem)
	}
	return n, err
}

// packetsIn returns a check of each packet completed by a write, given the bytes written so far.
func packetsIn(mu *sync.Mutex, check func(packets.ControlPacket) error) func([]byte) error {
	var sent []byte
	return func(p []byte) (problem error) {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, p...)
		for {
			n, size := 0, 1
			for ; size < len(sent); size++ {
				n |= int(sent[size]&127) << (7 * (size - 1))
				if sent[size]&128 == 0 {
					break
				}
			}
			if size >= len(sent) || len(sent) < size+1+n {
				return problem
			}
			packet, err := packets.ReadPacket(bytes.NewReader(sent[:size+1+n]))
			sent = sent[size+1+n:]
			if err != nil {
				return err
			}
			if err := check(packet); err != nil {
				problem = err
			}
		}
	}
}

// FuzzRetainedState runs a trace of packets through the connector while another client publishes: whatever the connector writes to the broker or delivers to the agent must be described by an approval still held.
func FuzzRetainedState(f *testing.F) {
	address := startMosquitto(f)
	publisher, err := connect(address)
	if err != nil {
		f.Fatal(err)
	}
	defer publisher.Close()
	f.Add([]byte{command("publish a 1")})
	f.Add([]byte{command("publish a 2"), command("pubrel")})
	f.Add([]byte{command("subscribe a 2"), command("deliver a 1")})
	f.Fuzz(func(t *testing.T, trace []byte) {
		// Fuzzing workers share the broker, so each run names its own topics.
		run := rand.Text()
		gate := &connectortest.Gate{Refuse: func(o facts.Observation) bool {
			return o.Parameters["topic"] == run+"/refused"
		}}
		holds := func(command, topic string) bool {
			return slices.ContainsFunc(gate.Approvals(), func(a connectortest.Approval) bool {
				return a.Held && a.Parameters["command"] == command && a.Parameters["topic"] == topic
			})
		}
		var mu sync.Mutex
		var problems []error
		failed := func(err error) {
			mu.Lock()
			defer mu.Unlock()
			problems = append(problems, err)
		}
		var upstreamMu, agentMu sync.Mutex
		released := map[uint16]string{}
		upstream := packetsIn(&upstreamMu, func(p packets.ControlPacket) error {
			switch v := p.(type) {
			case *packets.PublishPacket:
				released[v.MessageID] = v.TopicName
				if !holds("publish", v.TopicName) {
					return fmt.Errorf("a publish on %s reached the broker with no approval held for it", v.TopicName)
				}
			case *packets.PubrelPacket:
				if !holds("publish", released[v.MessageID]) {
					return fmt.Errorf("a release of %s reached the broker with no approval held for it", released[v.MessageID])
				}
			case *packets.SubscribePacket:
				for _, topic := range v.Topics {
					if !holds("subscribe", topic) {
						return fmt.Errorf("a subscription to %s reached the broker with no approval held for it", topic)
					}
				}
			}
			return nil
		})
		toAgent := packetsIn(&agentMu, func(p packets.ControlPacket) error {
			if v, ok := p.(*packets.PublishPacket); ok && !holds("receive", v.TopicName) {
				return fmt.Errorf("a message on %s reached the agent with no approval held for it", v.TopicName)
			}
			return nil
		})
		m, err := mqtt.Parse(json.RawMessage(`{"url": "mqtt://` + address + `"}`))
		if err != nil {
			t.Fatal(err)
		}
		serve := m.Handler(func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := new(net.Dialer).DialContext(ctx, network, address)
			return &hooked{conn, upstream, failed}, err
		}, func(context.Context) (string, error) { return "", nil }, 1<<16, 8)
		client, conn := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			serve(t.Context(), &hooked{conn, toAgent, failed}, "", connector.Target{}, gate.Gate)
		}()
		defer func() {
			client.Close()
			<-done
			mu.Lock()
			defer mu.Unlock()
			for _, err := range problems {
				t.Error(err)
			}
		}()
		var sendMu sync.Mutex
		send := func(p packets.ControlPacket) error {
			sendMu.Lock()
			defer sendMu.Unlock()
			return p.Write(client)
		}
		hello := packets.NewControlPacket(packets.Connect).(*packets.ConnectPacket)
		hello.ProtocolName, hello.ProtocolVersion, hello.CleanSession, hello.ClientIdentifier = "MQTT", 4, true, "agent"
		if send(hello) != nil {
			t.Fatal("the connector closed before connecting")
		}
		if ack, err := packets.ReadPacket(client); err != nil || ack.(*packets.ConnackPacket).ReturnCode != 0 {
			t.Fatalf("the connector refused to connect: %v", err)
		}
		barrier := run + "/barrier"
		subscribe := packets.NewControlPacket(packets.Subscribe).(*packets.SubscribePacket)
		subscribe.MessageID, subscribe.Topics, subscribe.Qoss = 1<<16-1, []string{barrier}, []byte{0}
		if send(subscribe) != nil {
			t.Fatal("the connector closed before subscribing")
		}
		pong, last := make(chan struct{}, 1), make(chan struct{}, 1)
		go func() {
			for {
				p, err := packets.ReadPacket(client)
				if err != nil {
					return
				}
				var answer packets.ControlPacket
				switch v := p.(type) {
				case *packets.PingrespPacket:
					pong <- struct{}{}
				case *packets.PublishPacket:
					if v.TopicName == barrier {
						last <- struct{}{}
					}
					switch v.Qos {
					case 1:
						answer = &packets.PubackPacket{FixedHeader: packets.FixedHeader{MessageType: packets.Puback}, MessageID: v.MessageID}
					case 2:
						answer = &packets.PubrecPacket{FixedHeader: packets.FixedHeader{MessageType: packets.Pubrec}, MessageID: v.MessageID}
					}
				case *packets.PubrelPacket:
					answer = &packets.PubcompPacket{FixedHeader: packets.FixedHeader{MessageType: packets.Pubcomp}, MessageID: v.MessageID}
				}
				if answer != nil {
					send(answer)
				}
			}
		}()
		wait := func(c <-chan struct{}) bool {
			select {
			case <-c:
				return true
			case <-done:
				return false
			case <-time.After(10 * time.Second):
				t.Fatal("the connector stopped answering")
				return false
			}
		}
		// Once the broker answers a ping, it has every subscription sent before it.
		ping := func() bool {
			return send(packets.NewControlPacket(packets.Pingreq)) == nil && wait(pong)
		}
		var id, pending uint16
		for _, b := range trace {
			args := strings.Fields(commands[int(b)%len(commands)])
			var p packets.ControlPacket
			id++
			switch args[0] {
			case "subscribe":
				s := packets.NewControlPacket(packets.Subscribe).(*packets.SubscribePacket)
				s.MessageID, s.Topics, s.Qoss = id, []string{run + "/" + args[1]}, []byte{args[2][0] - '0'}
				p = s
			case "unsubscribe":
				u := packets.NewControlPacket(packets.Unsubscribe).(*packets.UnsubscribePacket)
				u.MessageID, u.Topics = id, []string{run + "/" + args[1]}
				p = u
			case "publish", "deliver":
				v := packets.NewControlPacket(packets.Publish).(*packets.PublishPacket)
				v.TopicName, v.Qos, v.Payload = run+"/"+args[1], args[2][0]-'0', []byte("m")
				if v.Qos > 0 {
					v.MessageID = id
				}
				if v.Qos == 2 {
					pending = id
				}
				if args[0] == "deliver" {
					v.Qos, v.MessageID = 0, 0
					if !ping() {
						return
					}
					if err := v.Write(publisher); err != nil {
						t.Fatal(err)
					}
					continue
				}
				p = v
			case "pubrel":
				if pending == 0 {
					continue
				}
				r := packets.NewControlPacket(packets.Pubrel).(*packets.PubrelPacket)
				r.MessageID = pending
				p = r
			}
			if send(p) != nil {
				return
			}
		}
		if !ping() {
			return
		}
		// The broker delivers the publisher's messages in order, so once the last one arrives, every earlier one has reached the agent.
		v := packets.NewControlPacket(packets.Publish).(*packets.PublishPacket)
		v.TopicName, v.Payload = barrier, []byte("m")
		if err := v.Write(publisher); err != nil {
			t.Fatal(err)
		}
		if !wait(last) {
			return
		}
		for _, a := range gate.Approvals() {
			if a.Held && a.Parameters["command"] != "connect" && a.Parameters["command"] != "receive" {
				t.Errorf("an approval for %s %s is held after the broker answered", a.Parameters["command"], a.Parameters["topic"])
			}
		}
	})
}

func connect(address string) (net.Conn, error) {
	conn, err := net.Dial("tcp", address)
	if err != nil {
		return nil, err
	}
	hello := packets.NewControlPacket(packets.Connect).(*packets.ConnectPacket)
	hello.ProtocolName, hello.ProtocolVersion, hello.CleanSession, hello.ClientIdentifier = "MQTT", 4, true, "publisher"+rand.Text()
	if err := hello.Write(conn); err != nil {
		conn.Close()
		return nil, err
	}
	if _, err := packets.ReadPacket(conn); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// Fuzzing workers reach the broker their coordinator started through this variable, since they are stopped without cleaning up.
const serverVariable = "CONNECTORTEST_MQTT_ADDRESS"

func startMosquitto(f *testing.F) string {
	if address := os.Getenv(serverVariable); address != "" {
		return address
	}
	if _, err := exec.LookPath("mosquitto"); err != nil {
		f.Skip("mosquitto is not installed")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	_, port, _ := net.SplitHostPort(address)
	config := filepath.Join(f.TempDir(), "mosquitto.conf")
	if err := os.WriteFile(config, []byte("listener "+port+" 127.0.0.1\nallow_anonymous true\n"), 0o600); err != nil {
		f.Fatal(err)
	}
	server := exec.Command("mosquitto", "-c", config)
	if err := server.Start(); err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { server.Process.Kill(); server.Wait() })
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		conn, err := net.Dial("tcp", address)
		if err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			f.Fatal(err)
		}
	}
	f.Setenv(serverVariable, address)
	return address
}
