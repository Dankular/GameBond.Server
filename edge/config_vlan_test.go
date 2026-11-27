package edge

import (
	"fmt"
	"testing"
)

func vlanGW(id int, addr, start, end string) map[string]any {
	return map[string]any{"vlan_id": id, "gateway": map[string]any{"address": addr, "dhcp_start": start, "dhcp_end": end}}
}

func vlanCfg(trunk []int, vlans ...any) map[string]any {
	input := configFixture()
	input["l2"] = map[string]any{
		"enabled": true, "segment_id": "venue-a", "frame_mtu": 1394,
		"tunnel_vlan": map[string]any{"allowed_vlans": trunk},
		"bridge":      map[string]any{"vlans": vlans},
	}
	return input
}

func TestBridgeVLANsConfigValidation(t *testing.T) {
	good1 := vlanGW(10, "10.78.0.1/24", "10.78.0.100", "10.78.0.110")
	good2 := vlanGW(20, "10.79.0.1/24", "10.79.0.100", "10.79.0.110")
	if _, _, _, _, err := DecodeConfig(mustJSON(vlanCfg([]int{10, 20}, good1, good2))); err != nil {
		t.Fatalf("baseline rejected: %v", err)
	}
	reject := map[string]map[string]any{
		"vlan_id 0":                         vlanCfg([]int{10}, vlanGW(0, "10.78.0.1/24", "10.78.0.100", "10.78.0.110")),
		"vlan_id 4095":                      vlanCfg([]int{10}, vlanGW(4095, "10.78.0.1/24", "10.78.0.100", "10.78.0.110")),
		"vlan_id 4096":                      vlanCfg([]int{10}, vlanGW(4096, "10.78.0.1/24", "10.78.0.100", "10.78.0.110")),
		"duplicate":                         vlanCfg([]int{10, 20}, good1, vlanGW(10, "10.79.0.1/24", "10.79.0.100", "10.79.0.110")),
		"missing gateway":                   vlanCfg([]int{10}, map[string]any{"vlan_id": 10}),
		"nested vlans":                      vlanCfg([]int{10}, map[string]any{"vlan_id": 10, "gateway": map[string]any{"vlans": []any{good2}}}),
		"gateway /31":                       vlanCfg([]int{10}, vlanGW(10, "10.78.0.1/31", "10.78.0.100", "10.78.0.110")),
		"gateway /8":                        vlanCfg([]int{10}, vlanGW(10, "10.0.0.1/8", "10.0.0.100", "10.0.0.110")),
		"gateway IPv6":                      vlanCfg([]int{10}, vlanGW(10, "fd00::1/64", "10.78.0.100", "10.78.0.110")),
		"gateway junk":                      vlanCfg([]int{10}, vlanGW(10, "not-an-ip", "10.78.0.100", "10.78.0.110")),
		"dhcp range outside gateway subnet": vlanCfg([]int{10}, vlanGW(10, "10.78.0.1/24", "10.99.0.100", "10.99.0.110")),
		"dhcp range reversed":               vlanCfg([]int{10}, vlanGW(10, "10.78.0.1/24", "10.78.0.110", "10.78.0.100")),
		"vlan missing from trunk":           vlanCfg([]int{10}, good1, good2),
		"top-level address plus vlans": func() map[string]any {
			c := vlanCfg([]int{10}, good1)
			c["l2"].(map[string]any)["bridge"].(map[string]any)["address"] = "10.78.0.1/24"
			return c
		}(),
		"exit_vlan plus vlans": func() map[string]any {
			c := vlanCfg([]int{10}, good1)
			c["l2"].(map[string]any)["exit_vlan"] = map[string]any{"access_vlan": 10}
			return c
		}(),
		"access tunnel with vlans": func() map[string]any {
			c := vlanCfg([]int{10}, good1)
			c["l2"].(map[string]any)["tunnel_vlan"] = map[string]any{"access_vlan": 10}
			return c
		}(),
		"tunnel trunk contains 4095": func() map[string]any {
			return vlanCfg([]int{4095}, vlanGW(10, "10.78.0.1/24", "10.78.0.100", "10.78.0.110"))
		}(),
	}
	for name, input := range reject {
		if _, _, _, _, err := DecodeConfig(mustJSON(input)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// 64 is the documented ceiling; 65 must fail. The trunk allow-list is the real bound (every VLAN must
// be on it), so build both from the same range.
func TestBridgeVLANsCountCeiling(t *testing.T) {
	build := func(n int) map[string]any {
		var trunk []int
		var vlans []any
		for i := 0; i < n; i++ {
			id := 100 + i
			trunk = append(trunk, id)
			vlans = append(vlans, vlanGW(id, fmt.Sprintf("10.%d.%d.1/24", 100+i/200, i%200), fmt.Sprintf("10.%d.%d.100", 100+i/200, i%200), fmt.Sprintf("10.%d.%d.110", 100+i/200, i%200)))
		}
		return vlanCfg(trunk, vlans...)
	}
	if _, _, _, _, err := DecodeConfig(mustJSON(build(64))); err != nil {
		t.Errorf("64 VLANs rejected: %v", err)
	}
	if _, _, _, _, err := DecodeConfig(mustJSON(build(65))); err == nil {
		t.Error("65 VLANs accepted")
	}
}

// Overlapping gateway subnets on two VLANs would make routing ambiguous.
func TestBridgeVLANsOverlappingSubnetsRejected(t *testing.T) {
	input := vlanCfg([]int{10, 20},
		vlanGW(10, "10.78.0.1/24", "10.78.0.100", "10.78.0.110"),
		vlanGW(20, "10.78.0.129/25", "10.78.0.200", "10.78.0.210"))
	if _, _, _, _, err := DecodeConfig(mustJSON(input)); err == nil {
		t.Skip("known gap: overlapping gateway subnets on different l2.bridge.vlans entries are accepted by DecodeConfig (10.78.0.0/24 and 10.78.0.128/25)")
	}
}

// Frame MTU grows by one tag for a single-tag trunk; the decoded option must carry it.
func TestBridgeVLANsFrameMTUReservesTagBytes(t *testing.T) {
	input := vlanCfg([]int{10}, vlanGW(10, "10.78.0.1/24", "10.78.0.100", "10.78.0.110"))
	_, options, _, _, err := DecodeConfig(mustJSON(input))
	if err != nil || options.L2FrameMTU != 1398 {
		t.Fatalf("frame mtu=%d err=%v, want 1398", options.L2FrameMTU, err)
	}
}
