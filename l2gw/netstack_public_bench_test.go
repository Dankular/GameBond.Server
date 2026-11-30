package l2gw

import (
	"bytes"
	"context"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// publicStack is a netstack instance standing where the public interface would: one IPv4 address, a link endpoint
// for the NIC, and a static neighbour for the next hop. It measures what netstack itself costs per datagram,
// separate from the cost of the link under it.
type publicStack struct {
	s    *stack.Stack
	link *channel.Endpoint
	ep   tcpip.Endpoint
	q    waiter.Queue
}

var (
	pubLocal  = tcpip.AddrFrom4([4]byte{198, 51, 100, 1})
	pubRemote = tcpip.AddrFrom4([4]byte{203, 0, 113, 9})
	pubMAC    = tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 1})
	hopMAC    = tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 2})
)

func newPublicStack(tb testing.TB) *publicStack {
	tb.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	link := channel.New(4096, 1500, pubMAC)
	if err := s.CreateNIC(1, link); err != nil {
		tb.Fatal(err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: pubLocal.WithPrefix()}, stack.AddressProperties{}); err != nil {
		tb.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	ps := &publicStack{s: s, link: link}
	ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &ps.q)
	if err != nil {
		tb.Fatal(err)
	}
	if err := ep.Bind(tcpip.FullAddress{Addr: pubLocal, Port: 4242}); err != nil {
		tb.Fatal(err)
	}
	ps.ep = ep
	tb.Cleanup(func() { ep.Close(); s.Close() })
	return ps
}

// BenchmarkNetstackPublicTX is the cost of netstack building and queueing one UDP datagram on the public NIC
// (route lookup, neighbour, IP and UDP headers, checksum), drained by a reader the way a NIC ring would be.
func BenchmarkNetstackPublicTX(b *testing.B) {
	for _, size := range []int{64, 512, 1024, 1400} {
		b.Run(sizeName(size), func(b *testing.B) {
			ps := newPublicStack(b)
			payload := make([]byte, size-42)
			done := make(chan int64)
			go func() {
				var n int64
				for {
					pkt := ps.link.ReadContext(context.Background())
					if pkt == nil {
						break
					}
					pkt.DecRef()
					n++
					if n == int64(b.N) {
						break
					}
				}
				done <- n
			}()
			to := tcpip.FullAddress{Addr: pubRemote, Port: 7}
			b.ReportAllocs()
			b.ResetTimer()
			start := time.Now()
			for i := 0; i < b.N; i++ {
				for {
					_, err := ps.ep.Write(bytes.NewReader(payload), tcpip.WriteOptions{To: &to})
					if err == nil {
						break
					}
				}
			}
			got := <-done
			el := time.Since(start)
			b.StopTimer()
			b.ReportMetric(float64(got)/el.Seconds()/1e6, "Mpps")
			b.ReportMetric(float64(got)*float64(size)*8/el.Seconds()/1e9, "Gbit/s")
		})
	}
}
