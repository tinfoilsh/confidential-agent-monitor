module github.com/tinfoilsh/confidential-agent-monitor/connector/nats

go 1.27.3

require (
	github.com/nats-io/nats.go v1.54.0
	github.com/tinfoilsh/confidential-agent-monitor v0.0.0
)

require (
	github.com/gobwas/glob v0.2.3 // indirect
	github.com/klauspost/compress v1.20.0 // indirect
	github.com/nats-io/nkeys v0.4.16 // indirect
	github.com/nats-io/nuid v1.0.1 // indirect
	golang.org/x/crypto v0.57.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
)

replace github.com/tinfoilsh/confidential-agent-monitor => ../..
