package tunnel

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	// singBox is the program that routes a sandbox's traffic, and updateCA the one that rebuilds its trust store.
	singBox       = "/usr/local/bin/sing-box"
	updateCA      = "update-ca-certificates"
	singBoxFile   = "sing-box.json"
	temporaryType = ".tmp"
	// publicFile is the mode of a certificate that every program of the system reads.
	publicFile = 0o644

	tunDevice = "perimeter0"
	tunPrefix = "100.127.255.1/30"
	// fakeIPRange is the addresses that stand for host names on the way through the TUN device.
	fakeIPRange = "198.18.0.0/15"
	// socksOutbound names the way out through the session's SOCKS listener.
	socksOutbound = "monitor"
)

var (
	// systemCA is where a sandbox installs the Perimeter's CA for all its programs.
	systemCA = "/usr/local/share/ca-certificates/perimeter.crt"
	// directRoutes stay outside the TUN device: the ways to the Perimeter itself.
	directRoutes = []string{"10.254.0.1/32", "172.31.255.0/30"}
)

// Network prepares routing all traffic of this machine through the session: it installs the Perimeter's CA for the
// system, writes the configuration of sing-box and returns the command to run. It needs root.
func (s *Session) Network(ctx context.Context) ([]string, error) {
	listing, err := s.api.Connections(ctx)
	if err != nil {
		return nil, err
	}
	if !x509.NewCertPool().AppendCertsFromPEM([]byte(listing.CA)) {
		return nil, errInvalidCA
	}
	if installed, err := os.ReadFile(systemCA); err != nil || string(installed) != listing.CA {
		temporary := strings.TrimSuffix(systemCA, filepath.Ext(systemCA)) + temporaryType
		err := os.WriteFile(temporary, []byte(listing.CA), publicFile)
		if err == nil {
			// The mode of a new file is subject to the umask, and this is not.
			err = os.Chmod(temporary, publicFile)
		}
		if err == nil {
			err = os.Rename(temporary, systemCA)
		}
		if err != nil {
			return nil, err
		}
	}
	update := exec.CommandContext(ctx, updateCA, "--fresh")
	update.Env, update.Stdout, update.Stderr = s.client.Env, os.Stdout, os.Stderr
	if err := update.Run(); err != nil {
		return nil, ended(ctx, fmt.Errorf("%s: %w", updateCA, err))
	}
	config, err := json.Marshal(networkConfig(s.socksPort))
	if err != nil {
		return nil, err
	}
	file := filepath.Join(s.directory, singBoxFile)
	if err := os.WriteFile(file, config, privateFile); err != nil {
		return nil, err
	}
	return []string{singBox, "run", "-c", file}, nil
}

// networkConfig is the configuration of sing-box that sends everything to the SOCKS listener on socksPort.
func networkConfig(socksPort int) map[string]any {
	type object = map[string]any
	return object{
		"log": object{"level": "warn"},
		// FakeIP keeps the name of a host through the TUN device and the SOCKS hop. There is no upstream DNS and no
		// direct way out, and only A queries are answered because the CVM has no policy routing for IPv6.
		"dns": object{
			"servers": []object{{"type": "hosts", "tag": "hosts"},
				{"type": "fakeip", "tag": "fakeip", "inet4_range": fakeIPRange}},
			"rules": []object{{"query_type": []string{"A"}, "server": "fakeip"},
				{"action": "predefined", "rcode": "NOERROR"}},
		},
		"inbounds": []object{{"type": "tun", "interface_name": tunDevice,
			"address":    []string{tunPrefix},
			"auto_route": true, "route_exclude_address": directRoutes}},
		"outbounds": []object{{"type": "socks", "tag": socksOutbound, "server": loopback,
			"server_port": socksPort, "network": "tcp"}},
		"route": object{
			// SOCKS cannot carry ICMP, which is refused before the TUN device makes up replies to it.
			"rules": []object{{"network": "icmp", "action": "reject"},
				{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"},
				{"network": "udp", "action": "reject"}},
			"final": socksOutbound,
		},
	}
}
