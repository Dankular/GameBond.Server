package l2gw

// stackCounters reports the gVisor stack's receive-side drop and error counters that are nonzero, so a
// segment that never reaches a flow can be traced to the layer that refused it.
func (g *Gateway) stackCounters() map[string]uint64 {
	s := g.stack.Stats()
	out := map[string]uint64{}
	add := func(k string, v uint64) {
		if v != 0 {
			out[k] = v
		}
	}
	add("ip_invalid_dst", s.IP.InvalidDestinationAddressesReceived.Value())
	add("ip_invalid_src", s.IP.InvalidSourceAddressesReceived.Value())
	add("ip_malformed", s.IP.MalformedPacketsReceived.Value())
	add("ip_frag_errors", s.IP.MalformedFragmentsReceived.Value())
	add("tcp_checksum", s.TCP.ChecksumErrors.Value())
	add("tcp_invalid_segments", s.TCP.InvalidSegmentsReceived.Value())
	add("tcp_listen_overflow_syn", s.TCP.ListenOverflowSynDrop.Value())
	add("tcp_retransmits", s.TCP.Retransmits.Value())
	add("tcp_resets_received", s.TCP.ResetsReceived.Value())
	add("udp_checksum", s.UDP.ChecksumErrors.Value())
	add("udp_malformed", s.UDP.MalformedPacketsReceived.Value())
	add("udp_no_port", s.UDP.UnknownPortErrors.Value())
	add("udp_rcvbuf_errors", s.UDP.ReceiveBufferErrors.Value())
	add("tcp_fast_retransmit", s.TCP.FastRetransmit.Value())
	add("tcp_fast_recovery", s.TCP.FastRecovery.Value())
	add("tcp_sack_recovery", s.TCP.SACKRecovery.Value())
	add("tcp_tlp_recovery", s.TCP.TLPRecovery.Value())
	add("tcp_rto_timeouts", s.TCP.Timeouts.Value())
	add("tcp_slow_start_retransmits", s.TCP.SlowStartRetransmits.Value())
	add("tcp_spurious_recovery", s.TCP.SpuriousRecovery.Value())
	add("tcp_spurious_rto_recovery", s.TCP.SpuriousRTORecovery.Value())
	add("tcp_dsack_segments", s.TCP.SegmentsAckedWithDSACK.Value())
	add("tcp_established", uint64(s.TCP.CurrentEstablished.Value()))
	add("tcp_established_timedout", s.TCP.EstablishedTimedout.Value())
	add("tcp_segments_sent", s.TCP.SegmentsSent.Value())
	add("tcp_segment_send_errors", s.TCP.SegmentSendErrors.Value())
	add("arp_requests_received", s.ARP.RequestsReceived.Value())
	add("arp_unknown_target", s.ARP.RequestsReceivedUnknownTargetAddress.Value())
	add("arp_malformed", s.ARP.MalformedPacketsReceived.Value())
	add("igmp_queries", s.IGMP.PacketsReceived.MembershipQuery.Value())
	add("igmp_reports", s.IGMP.PacketsReceived.V1MembershipReport.Value()+s.IGMP.PacketsReceived.V2MembershipReport.Value()+s.IGMP.PacketsReceived.V3MembershipReport.Value())
	add("igmp_leaves", s.IGMP.PacketsReceived.LeaveGroup.Value())
	add("igmp_invalid", s.IGMP.PacketsReceived.Invalid.Value()+s.IGMP.PacketsReceived.ChecksumErrors.Value())
	add("icmp_v4_echo_request", s.ICMP.V4.PacketsReceived.EchoRequest.Value())
	add("icmp_v4_unreachable", s.ICMP.V4.PacketsReceived.DstUnreachable.Value())
	add("icmp_v6_neighbor_solicit", s.ICMP.V6.PacketsReceived.NeighborSolicit.Value())
	add("icmp_v6_router_solicit", s.ICMP.V6.PacketsReceived.RouterSolicit.Value())
	add("icmp_v6_mld_reports", s.ICMP.V6.PacketsReceived.MulticastListenerReport.Value()+s.ICMP.V6.PacketsReceived.MulticastListenerReportV2.Value())
	add("icmp_v6_mld_queries", s.ICMP.V6.PacketsReceived.MulticastListenerQuery.Value())
	add("nic_rx_drops", s.DroppedPackets.Value())
	return out
}
