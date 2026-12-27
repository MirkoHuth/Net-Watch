package main

import (
	"encoding/binary"
	"net/netip"
)

// decodeNet liest ein Ereignis von Microsoft-Windows-Kernel-Network.
// Aufbau: PID, Größe, Ziel, Quelle, Zielport, Quellport.
func decodeNet(id uint16, d []byte, local map[netip.Addr]bool) (k FlowKey, size uint32, sent, ok bool) {
	v6 := false
	switch id {
	case 10, 11:
		k.Proto = "TCP"
	case 26, 27:
		k.Proto, v6 = "TCP", true
	case 42, 43:
		k.Proto = "UDP"
	case 58, 59:
		k.Proto, v6 = "UDP", true
	default:
		return
	}
	sent = id%2 == 0 // gerade: gesendet, ungerade: empfangen
	n := 4
	if v6 {
		n = 16
	}
	if len(d) < 8+2*n+4 {
		return
	}
	k.PID, size = binary.LittleEndian.Uint32(d), binary.LittleEndian.Uint32(d[4:])
	addr := func(b []byte) netip.Addr {
		a, _ := netip.AddrFromSlice(b[:n])
		return a.Unmap()
	}
	da, sa := addr(d[8:]), addr(d[8+n:])
	dp, sp := binary.BigEndian.Uint16(d[8+2*n:]), binary.BigEndian.Uint16(d[10+2*n:])
	if da.IsLoopback() || sa.IsLoopback() || da == sa {
		return
	}
	k.L, k.R = netip.AddrPortFrom(sa, sp), netip.AddrPortFrom(da, dp)
	// Bei manchen Empfangsereignissen sind Quelle und Ziel vertauscht
	if !local[sa] && (local[da] || !sa.IsUnspecified() && scopeOf(da) == "multicast") {
		k.L, k.R = k.R, k.L
	}
	return k, size, sent, true
}
