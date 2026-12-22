module github.com/Dankular/GameBond.Server

go 1.26.0

require golang.org/x/crypto v0.59.0

require golang.org/x/sys v0.50.0

require (
	github.com/ebitengine/purego v0.11.2 // indirect
	github.com/go-ole/go-ole v1.2.6 // indirect
	github.com/google/btree v1.1.2 // indirect
	github.com/lufia/plan9stats v0.0.0-20211012122336-39d0f177ccd0 // indirect
	github.com/power-devops/perfstat v0.0.0-20260805114148-88456608a4f6 // indirect
	github.com/shirou/gopsutil/v4 v4.26.10 // indirect
	github.com/tklauser/go-sysconf v0.4.0 // indirect
	github.com/tklauser/numcpus v0.12.0 // indirect
	github.com/yusufpapurcu/wmi v1.2.4 // indirect
	golang.org/x/time v0.7.0 // indirect
)

require (
	github.com/Dankular/GameBond.Core v0.1.43-0.20261222015211-a34f726b4b7a
	golang.org/x/net v0.62.0
	gvisor.dev/gvisor v0.0.0-20250503011706-39ed1f5ac29c
)

// A trimmed copy of gVisor (only the packages we build) with one patch in
// pkg/tcpip/stack/addressable_endpoint_state.go; see third_party/gvisor/PATCH.md.
replace gvisor.dev/gvisor => ./third_party/gvisor
