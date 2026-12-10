module fluxnet/agent

go 1.23

require (
	fluxnet/pkg/protocol v0.0.0
	github.com/coder/websocket v1.8.12
	golang.org/x/time v0.8.0
)

require (
	github.com/klauspost/cpuid/v2 v2.2.8 // indirect
	github.com/zeebo/blake3 v0.2.4 // indirect
	golang.org/x/sys v0.5.0 // indirect
	golang.org/x/text v0.18.0 // indirect
)

replace fluxnet/pkg/protocol => ../pkg/protocol
