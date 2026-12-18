module github.com/tinfoilsh/confidential-agent-monitor/core/tomledit

go 1.27.3

require (
	github.com/pelletier/go-toml/v2 v2.4.4-0.20260718201843-686c980c4758
	github.com/tinfoilsh/confidential-agent-monitor v0.0.0
)

require github.com/gobwas/glob v0.2.3 // indirect

replace github.com/tinfoilsh/confidential-agent-monitor => ../..
