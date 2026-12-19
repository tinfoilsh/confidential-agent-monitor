package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

// wantNetworkConfig is the configuration of sing-box for the SOCKS port 1080.
const wantNetworkConfig = `{"dns": {"rules": [{"query_type": ["A"], "server": "fakeip"}, {"action": "predefined", "rcode": "NOERROR"}],
	"servers": [{"tag": "hosts", "type": "hosts"}, {"inet4_range": "198.18.0.0/15", "tag": "fakeip", "type": "fakeip"}]},
	"inbounds": [{"address": ["100.127.255.1/30"], "auto_route": true, "interface_name": "perimeter0",
		"route_exclude_address": ["10.254.0.1/32", "172.31.255.0/30"], "type": "tun"}],
	"log": {"level": "warn"},
	"outbounds": [{"network": "tcp", "server": "127.0.0.1", "server_port": 1080, "tag": "monitor", "type": "socks"}],
	"route": {"final": "monitor", "rules": [{"action": "reject", "network": "icmp"}, {"action": "sniff"},
		{"action": "hijack-dns", "protocol": "dns"}, {"action": "reject", "network": "udp"}]}}`

func sameJSON(t *testing.T, got []byte, want string) bool {
	t.Helper()
	var a, b any
	if err := errors.Join(json.Unmarshal(got, &a), json.Unmarshal([]byte(want), &b)); err != nil {
		t.Fatal(err)
	}
	return reflect.DeepEqual(a, b)
}

func TestNetworkConfig(t *testing.T) {
	got, err := json.Marshal(networkConfig(1080))
	if err != nil || !sameJSON(t, got, wantNetworkConfig) {
		t.Errorf("networkConfig = %s, %v, want %s", got, err, wantNetworkConfig)
	}
}

func TestNetwork(t *testing.T) {
	tools := t.TempDir()
	write(t, filepath.Join(tools, "update-ca-certificates"), "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '"+tools+"/args'\n[ -f '"+tools+"/fail' ] && exit 3\nexit 0\n")
	if err := os.Chmod(filepath.Join(tools, "update-ca-certificates"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", tools)
	installed := filepath.Join(t.TempDir(), "perimeter.crt")
	defer func(real string) { systemCA = real }(systemCA)
	systemCA = installed

	ca := testCA(t)
	session := testSession(t, listingOf(t, ca), nil)
	session.socksPort = 1080
	command, err := session.Network(context.Background())
	config := filepath.Join(session.Directory(), "sing-box.json")
	if want := []string{"/usr/local/bin/sing-box", "run", "-c", config}; err != nil || !slices.Equal(command, want) {
		t.Fatalf("Network = %q, %v, want %q", command, err, want)
	}
	if !sameJSON(t, []byte(read(t, config)), wantNetworkConfig) {
		t.Errorf("sing-box.json = %s", read(t, config))
	}
	if info, err := os.Stat(installed); err != nil || info.Mode().Perm() != 0o644 || read(t, installed) != ca {
		t.Errorf("installed CA: %v, %v", info, err)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(installed), "*")); len(left) != 1 {
		t.Errorf("the CA directory holds %q", left)
	}
	if got := read(t, filepath.Join(tools, "args")); got != "--fresh\n" {
		t.Errorf("update-ca-certificates ran with %q", got)
	}

	// The CA that is installed already stays as it is, and the system's bundle is still made anew.
	if err := os.Chmod(installed, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := session.Network(context.Background()); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(installed); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the same CA was installed again: %v, %v", info, err)
	}
	if got := read(t, filepath.Join(tools, "args")); got != "--fresh\n--fresh\n" {
		t.Errorf("update-ca-certificates ran with %q", got)
	}

	other := testCA(t)
	session = testSession(t, listingOf(t, other), nil)
	if _, err := session.Network(context.Background()); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(installed); err != nil || info.Mode().Perm() != 0o644 || read(t, installed) != other {
		t.Errorf("replaced CA: %v, %v", info, err)
	}

	write(t, filepath.Join(tools, "fail"), "")
	if _, err := session.Network(context.Background()); err == nil || err.Error() != "update-ca-certificates: exit status 3" {
		t.Errorf("Network with a failing update-ca-certificates = %v", err)
	}
	session = testSession(t, listingOf(t, "not a certificate"), nil)
	if _, err := session.Network(context.Background()); err == nil || err.Error() != "invalid CA certificate from the Perimeter" || read(t, installed) != other {
		t.Errorf("Network with an unreadable CA = %v", err)
	}
}
