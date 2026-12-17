//go:build windows

package main

import (
	"fmt"
	"net"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// detectUplinks reads the machine-local uplink settings of the named Windows adapters: the client config keys
// bind, gateways, interface_ids, interface_indices and interface_names, in the order the names are given. It
// only reads; an adapter that is down, has no routable IPv4 address or has no IPv4 gateway is an error.
func detectUplinks(names []string) (map[string]any, error) {
	size := uint32(32 * 1024)
	var buf []byte
	var head *windows.IpAdapterAddresses
	for try := 0; ; try++ {
		buf = make([]byte, size)
		head = (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0, head, &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW || try >= 3 {
			return nil, fmt.Errorf("GetAdaptersAddresses: %w", err)
		}
	}
	byName := map[string]*windows.IpAdapterAddresses{}
	for a := head; a != nil; a = a.Next {
		byName[strings.ToLower(windows.UTF16PtrToString(a.FriendlyName))] = a
	}
	var bind, gateways, ids, indices, friendly []any
	for _, name := range names {
		a, ok := byName[strings.ToLower(name)]
		if !ok {
			return nil, fmt.Errorf("uplink %q: no such adapter", name)
		}
		if a.OperStatus != windows.IfOperStatusUp {
			return nil, fmt.Errorf("uplink %q is not up", name)
		}
		var ip net.IP
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			c := u.Address.IP()
			if c4 := c.To4(); c4 != nil && !c4.IsLinkLocalUnicast() && !c4.IsLoopback() {
				ip = c4
				break
			}
		}
		if ip == nil {
			return nil, fmt.Errorf("uplink %q has no routable IPv4 address", name)
		}
		var gw net.IP
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			if c4 := g.Address.IP().To4(); c4 != nil && !c4.IsUnspecified() {
				gw = c4
				break
			}
		}
		if gw == nil {
			return nil, fmt.Errorf("uplink %q has no IPv4 gateway", name)
		}
		bind = append(bind, []any{ip.String(), 0})
		gateways = append(gateways, gw.String())
		ids = append(ids, "{"+strings.Trim(windows.BytePtrToString(a.AdapterName), "{}")+"}")
		indices = append(indices, int(a.IfIndex))
		friendly = append(friendly, windows.UTF16PtrToString(a.FriendlyName))
	}
	return map[string]any{
		"bind":              bind,
		"gateways":          gateways,
		"interface_ids":     ids,
		"interface_indices": indices,
		"interface_names":   friendly,
	}, nil
}
