package l2gw

import (
	"fmt"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// BenchmarkAddressMissWithManyFlows is the cost of the first packet to a new destination on a spoofing gateway
// that already holds n temporary addresses (one per live flow). Run it with and without
// -overlay=third_party/gvisor/overlay.json to see the build patch (see third_party/gvisor/README.md).
func BenchmarkAddressMissWithManyFlows(b *testing.B) {
	for _, n := range []int{100, 2000, 20000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}})
			if err := s.CreateNIC(1, channel.New(8, 1500, "")); err != nil {
				b.Fatal(err)
			}
			if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber,
				AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
				b.Fatal(err)
			}
			s.SetSpoofing(1, true)
			ep, _ := s.GetNetworkEndpoint(1, ipv4.ProtocolNumber)
			ae := ep.(stack.AddressableEndpoint)
			held := make([]stack.AddressEndpoint, 0, n)
			for i := 0; i < n; i++ {
				held = append(held, ae.AcquireAssignedAddress(tcpip.AddrFrom4([4]byte{100, byte(i >> 16), byte(i >> 8), byte(i)}), true, stack.NeverPrimaryEndpoint, false))
			}
			_ = header.IPv4MinimumSize
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				a := ae.AcquireAssignedAddress(tcpip.AddrFrom4([4]byte{200, byte(i >> 16), byte(i >> 8), byte(i)}), false, stack.NeverPrimaryEndpoint, false)
				if a != nil {
					a.DecRef()
				}
			}
			b.StopTimer()
			for _, h := range held {
				h.DecRef()
			}
		})
	}
}

// The build patch (third_party/gvisor) must not change what a lookup finds.
func TestAddressLookupStillMatchesBroadcastAndTemporaries(t *testing.T) {
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}})
	if err := s.CreateNIC(1, channel.New(8, 1500, "")); err != nil {
		t.Fatal(err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	ep, _ := s.GetNetworkEndpoint(1, ipv4.ProtocolNumber)
	ae := ep.(stack.AddressableEndpoint)
	bcast := tcpip.AddrFrom4([4]byte{10, 0, 0, 255})
	if a := ae.AcquireAssignedAddress(bcast, false, stack.NeverPrimaryEndpoint, false); a == nil {
		t.Fatal("subnet broadcast address no longer resolves")
	} else {
		a.DecRef()
	}
	if a := ae.AcquireAssignedAddress(tcpip.AddrFrom4([4]byte{8, 8, 8, 8}), false, stack.NeverPrimaryEndpoint, false); a != nil {
		t.Fatal("foreign address resolved without spoofing")
	}
	own := ae.AcquireAssignedAddress(tcpip.AddrFrom4([4]byte{8, 8, 8, 8}), true, stack.NeverPrimaryEndpoint, false)
	if own == nil {
		t.Fatal("temporary address was not created")
	}
	if a := ae.AcquireAssignedAddress(tcpip.AddrFrom4([4]byte{8, 8, 8, 8}), false, stack.NeverPrimaryEndpoint, false); a == nil {
		t.Fatal("held temporary address not found")
	} else {
		a.DecRef()
	}
	own.DecRef()
	if a := ae.AcquireAssignedAddress(tcpip.AddrFrom4([4]byte{8, 8, 8, 8}), false, stack.NeverPrimaryEndpoint, false); a != nil {
		t.Fatal("released temporary address still resolves")
	}
	if a := ae.AcquireAssignedAddress(bcast, false, stack.NeverPrimaryEndpoint, false); a == nil {
		t.Fatal("broadcast lost after temporaries came and went")
	} else {
		a.DecRef()
	}
}
