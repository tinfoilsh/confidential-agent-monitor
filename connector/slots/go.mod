module github.com/tinfoilsh/confidential-agent-monitor/connector/slots

go 1.27.3

require (
	github.com/aws/aws-sdk-go-v2 v1.47.1
	github.com/aws/smithy-go v1.28.1
	github.com/tinfoilsh/confidential-agent-monitor v0.0.0
)

require github.com/gobwas/glob v0.2.3 // indirect

replace github.com/tinfoilsh/confidential-agent-monitor => ../..
