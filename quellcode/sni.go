package main

import (
	"encoding/binary"
	"net/netip"
)

// sniReader findet in IPv4-Paketen den Servernamen des TLS-Verbindungsaufbaus.
// Es wird nur das erste, ohnehin unverschlüsselte Paket gelesen.
type sniReader struct {
	part map[netip.AddrPort]*sniPart // Schlüssel: Zieladresse mit lokalem Port
}

type sniPart struct {
	next uint32
	data []byte
}

func (s *sniReader) packet(p []byte) (netip.Addr, string) {
	none := netip.Addr{}
	if len(p) < 40 || p[0]>>4 != 4 || p[9] != 6 {
		return none, ""
	}
	h := int(p[0]&15) * 4
	if h < 20 || len(p) < h+20 {
		return none, ""
	}
	dst := netip.AddrFrom4([4]byte(p[16:20]))
	t := p[h:]
	if binary.BigEndian.Uint16(t[2:]) != 443 {
		return none, ""
	}
	off := int(t[12]>>4) * 4
	if off < 20 || len(t) <= off {
		return none, ""
	}
	d, seq := t[off:], binary.BigEndian.Uint32(t[4:])
	k := netip.AddrPortFrom(dst, binary.BigEndian.Uint16(t))
	if s.part == nil {
		s.part = map[netip.AddrPort]*sniPart{}
	}
	if q := s.part[k]; q != nil {
		if q.next != seq {
			return none, ""
		}
		q.data = append(q.data, d...)
		q.next += uint32(len(d))
		n, more := parseSNI(q.data)
		if !more || len(q.data) > 16<<10 {
			delete(s.part, k)
		}
		return dst, n
	}
	if len(d) < 6 || d[0] != 0x16 || d[1] != 3 || d[5] != 1 {
		return none, ""
	}
	n, more := parseSNI(d)
	if more {
		if len(s.part) > 256 {
			clear(s.part)
		}
		s.part[k] = &sniPart{seq + uint32(len(d)), append([]byte{}, d...)}
	}
	return dst, n
}

// parseSNI liefert den Namen; more bedeutet, dass noch Daten fehlen.
func parseSNI(d []byte) (name string, more bool) {
	if len(d) < 9 {
		return "", true
	}
	if d[0] != 0x16 || d[5] != 1 {
		return "", false
	}
	want := 5 + int(binary.BigEndian.Uint16(d[3:]))
	full := len(d) >= want
	if full {
		d = d[:want]
	}
	fail := func() (string, bool) { return "", !full }
	i := 9 + 2 + 32
	if i >= len(d) {
		return fail()
	}
	i += 1 + int(d[i])
	if i+2 > len(d) {
		return fail()
	}
	i += 2 + int(binary.BigEndian.Uint16(d[i:]))
	if i >= len(d) {
		return fail()
	}
	i += 1 + int(d[i])
	i += 2
	for i+4 <= len(d) {
		typ, n := binary.BigEndian.Uint16(d[i:]), int(binary.BigEndian.Uint16(d[i+2:]))
		i += 4
		if i+n > len(d) {
			return fail()
		}
		if typ == 0 && n > 5 {
			l := int(binary.BigEndian.Uint16(d[i+3:]))
			if 5+l > n {
				return "", false
			}
			b := d[i+5 : i+5+l]
			for _, c := range b {
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
					return "", false
				}
			}
			return string(b), false
		}
		i += n
	}
	return fail()
}
