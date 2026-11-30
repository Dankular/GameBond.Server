//go:build !linux

package l2gw

// The packet-socket link is Linux only; elsewhere the raw path runs only over a test-supplied link.
func openEnvLink() (*rawTX, frameLink, error) { return nil, nil, nil }
