package config

import (
	_ "embed"
	"maps"
	"slices"

	"github.com/tinfoilsh/confidential-agent-monitor/connector/catalog"
)

const (
	PerimeterConnection = "perimeter"
	// Every identity is in it, beneath its own access and its other groups.
	GlobalGroup = "global"
)

// Actions on the perimeter connection, as perimeter.json defines them.
const (
	OverviewRead       = "overview.read"
	OverviewPanel      = "overview.read.panel"
	PolicyRead         = "policy.read"
	PolicyReadGlobal   = "policy.read.global"
	PolicyPreview      = "policy.preview"
	PolicyWrite        = "policy.write"
	CredentialsWrite   = "credentials.write"
	ConnectionsControl = "connections.control"
	IdentitiesEnroll   = "enroll"
	LabelsWrite        = "labels.write"
	RequestsRead       = "requests.read"
	RequestsAnswer     = "requests.answer"
	RequestsSave       = "requests.save"
	ProposalsAnswer    = "proposals.answer"
	ProposalsOthers    = "proposals.others"
	AuditRead          = "audit.read"
	CatalogsRead       = "catalogs.read"
	IdentityExplain    = "explain"
	BunkersRelay       = "bunkers.relay"
	RoutesPublish      = "routes.publish"
	PushWrite          = "push.write"
)

// Enrolling a device grants these on the perimeter connection.
var deviceActions = map[string]Mode{RoutesPublish: ModeAllow, PolicyRead: ModeAllow, ProposalsOthers: ModeAllow}

//go:embed perimeter.json
var perimeterJSON []byte

// Built in rather than in the preset catalog, since no policy configures the connection.
var perimeterPreset = func() *catalog.Preset {
	p, err := catalog.Decode(perimeterJSON)
	if err != nil {
		panic(err)
	}
	return p
}()

var (
	builtinConnection = Connection{Preset: PerimeterConnection, Contents: AudienceMe, Sends: AudienceMe}
)

// Connection is a configured connection or the built-in one for the Perimeter's own API.
func (c *Config) Connection(name string) (Connection, bool) {
	if name == PerimeterConnection {
		return builtinConnection, true
	}
	conn, ok := c.Connections[name]
	return conn, ok
}

func (c *Config) Preset(connection string) *catalog.Preset {
	if connection == PerimeterConnection {
		return perimeterPreset
	}
	return c.Presets[c.Connections[connection].Preset]
}

func (c *Config) connectionNames() []string {
	return append(slices.Collect(maps.Keys(c.Connections)), PerimeterConnection)
}
