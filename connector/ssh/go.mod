module github.com/tinfoilsh/confidential-agent-monitor/connector/ssh

go 1.27.3

require (
	github.com/tinfoilsh/confidential-agent-monitor v0.0.0
	golang.org/x/crypto v0.57.0
	mvdan.cc/sh/v3 v3.14.1
)

require (
	github.com/gobwas/glob v0.2.3 // indirect
	golang.org/x/sys v0.48.0 // indirect
)

replace github.com/tinfoilsh/confidential-agent-monitor => ../..
