package main

import (
	"encoding/xml"
	"net/netip"
	"strconv"
	"strings"
)

// parse5157 liest das Windows-Ereignis „Verbindung wurde blockiert“.
func parse5157(s string) (BlockedEvent, bool) {
	var x struct {
		Data []struct {
			Name string `xml:"Name,attr"`
			V    string `xml:",chardata"`
		} `xml:"EventData>Data"`
	}
	if xml.Unmarshal([]byte(s), &x) != nil {
		return BlockedEvent{}, false
	}
	m := map[string]string{}
	for _, d := range x.Data {
		m[d.Name] = strings.TrimSpace(d.V)
	}
	ap := func(a, p string) netip.AddrPort {
		ip, _ := netip.ParseAddr(m[a])
		n, _ := strconv.ParseUint(m[p], 10, 16)
		return netip.AddrPortFrom(ip.WithZone("").Unmap(), uint16(n))
	}
	b := BlockedEvent{App: m["Application"], Out: m["Direction"] == "%%14593", Local: ap("SourceAddress", "SourcePort"), Remote: ap("DestAddress", "DestPort")}
	if !b.Remote.Addr().IsValid() {
		return b, false
	}
	b.Port = b.Remote.Port()
	if !b.Out {
		// Eingehend: Quelle ist das fremde Gerät, Ziel der eigene PC
		b.Local, b.Remote = b.Remote, b.Local
		b.Port = b.Local.Port()
	}
	switch m["Protocol"] {
	case "6":
		b.Proto = "TCP"
	case "17":
		b.Proto = "UDP"
	case "1", "58":
		b.Proto = "ICMP"
	default:
		b.Proto = m["Protocol"]
	}
	return b, true
}
