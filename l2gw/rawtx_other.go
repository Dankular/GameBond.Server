//go:build !linux

package l2gw

import "net/netip"

// rawTX is Linux only; elsewhere the datagram always goes out the mapping's socket.
type rawTX struct{}

func newRawTXFromEnv() (*rawTX, error)                    { return nil, nil }
func (r *rawTX) send(uint16, netip.AddrPort, []byte) bool { return false }
