package teleport

type TeleportFacts struct {
	Kind  string   `json:"kind"`
	Proxy string   `json:"proxy"`
	Node  string   `json:"node,omitempty"`
	Role  string   `json:"role,omitempty"`
	Path  string   `json:"path,omitempty"`
	ALPN  []string `json:"alpn,omitempty"`
}

type Details struct {
	Teleport *TeleportFacts `json:"teleport,omitempty"`
}
