//go:build !linux

package edge

// hostLoad has no host to sample off Linux; the exit then sends no load report.
type hostLoad struct{}

func newHostLoad() *hostLoad { return &hostLoad{} }

func (*hostLoad) Report() []byte { return nil }
