module github.com/tinfoilsh/confidential-agent-monitor/connector/teleport

go 1.27.3

require (
	github.com/tinfoilsh/confidential-agent-monitor v0.0.0
	google.golang.org/protobuf v1.36.12
)

require code.dny.dev/ssrf v0.3.0 // indirect

replace github.com/tinfoilsh/confidential-agent-monitor => ../..
