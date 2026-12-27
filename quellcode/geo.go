package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/binary"
	"io"
	"net/netip"
	"sort"
	"strings"
)

//go:embed geo.bin.gz
var geoRaw []byte

type geoTable struct {
	start []uint64
	val   []uint32
}

// GeoDB löst IP-Adressen ohne Internetzugriff nach Land und Netzbetreiber auf.
type GeoDB struct {
	cc   []string
	org  []string
	asn  []uint32
	c, a [2]geoTable // 0 = IPv4, 1 = IPv6 (obere 64 Bit)
}

func loadGeo() (*GeoDB, error) {
	z, err := gzip.NewReader(bytes.NewReader(geoRaw))
	if err != nil {
		return nil, err
	}
	r := bufio.NewReaderSize(z, 1<<16)
	var rerr error
	uv := func() uint64 {
		v, e := binary.ReadUvarint(r)
		if e != nil && rerr == nil {
			rerr = e
		}
		return v
	}
	str := func() string {
		b := make([]byte, uv())
		if _, e := io.ReadFull(r, b); e != nil && rerr == nil {
			rerr = e
		}
		return string(b)
	}
	g := &GeoDB{}
	for n := uv(); n > 0 && rerr == nil; n-- {
		g.cc = append(g.cc, str())
	}
	for n := uv(); n > 0 && rerr == nil; n-- {
		g.asn = append(g.asn, uint32(uv()))
		g.org = append(g.org, str())
	}
	for _, t := range []*geoTable{&g.c[0], &g.c[1], &g.a[0], &g.a[1]} {
		n := int(uv())
		if rerr != nil {
			break
		}
		t.start, t.val = make([]uint64, n), make([]uint32, n)
		p := uint64(0)
		for i := range t.start {
			p += uv()
			t.start[i] = p
		}
		for i := range t.val {
			t.val[i] = uint32(uv())
		}
	}
	return g, rerr
}

func addrNum(a netip.Addr) (int, uint64) {
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		return 0, uint64(binary.BigEndian.Uint32(b[:]))
	}
	b := a.As16()
	return 1, binary.BigEndian.Uint64(b[:8])
}

func (t *geoTable) find(n uint64) uint32 {
	i := sort.Search(len(t.start), func(i int) bool { return t.start[i] > n }) - 1
	if i < 0 {
		return 0
	}
	return t.val[i]
}

// Lookup liefert Ländercode, AS-Nummer und lesbaren Betreibernamen.
func (g *GeoDB) Lookup(a netip.Addr) (cc string, asn uint32, org string) {
	if g == nil || scopeOf(a) != "internet" {
		return
	}
	k, n := addrNum(a)
	i := g.a[k].find(n)
	return g.cc[g.c[k].find(n)], g.asn[i], prettyOrg(g.org[i])
}

// Ranges liefert alle Adressbereiche eines Netzbetreibers als "von-bis".
func (g *GeoDB) Ranges(asn uint32) []string {
	var out []string
	if g == nil || asn == 0 {
		return out
	}
	for k := 0; k < 2; k++ {
		t := &g.a[k]
		for i, v := range t.val {
			if g.asn[v] != asn || i+1 >= len(t.start) {
				continue
			}
			lo, hi := t.start[i], t.start[i+1]-1
			if k == 0 {
				var a, b [4]byte
				binary.BigEndian.PutUint32(a[:], uint32(lo))
				binary.BigEndian.PutUint32(b[:], uint32(hi))
				out = append(out, netip.AddrFrom4(a).String()+"-"+netip.AddrFrom4(b).String())
			} else {
				var a, b [16]byte
				binary.BigEndian.PutUint64(a[:8], lo)
				binary.BigEndian.PutUint64(b[:8], hi)
				binary.BigEndian.PutUint64(b[8:], ^uint64(0))
				out = append(out, netip.AddrFrom16(a).String()+"-"+netip.AddrFrom16(b).String())
			}
		}
	}
	return out
}

var orgAlias = []struct{ pre, name string }{
	{"GOOGLE", "Google"}, {"MICROSOFT", "Microsoft"}, {"AMAZON", "Amazon"}, {"CLOUDFLARE", "Cloudflare"},
	{"AKAMAI", "Akamai"}, {"FASTLY", "Fastly"}, {"FACEBOOK", "Meta"}, {"APPLE", "Apple"}, {"NETFLIX", "Netflix"},
	{"DTAG", "Deutsche Telekom"}, {"VODANET", "Vodafone"}, {"VODAFONE", "Vodafone"}, {"HETZNER", "Hetzner"}, {"OVH", "OVH"},
	{"TWITTER", "X (Twitter)"}, {"VALVE", "Valve (Steam)"}, {"GITHUB", "GitHub"}, {"DIGITALOCEAN", "DigitalOcean"},
	{"ANTHROPIC", "Anthropic"}, {"IONOS", "IONOS"}, {"TELEFONICA_DEUTSCHLAND", "O2 Telefónica"}, {"SPOTIFY", "Spotify"},
	{"TELEGRAM", "Telegram"}, {"DROPBOX", "Dropbox"}, {"ZOOM-VIDEO", "Zoom"}, {"ORACLE", "Oracle"}, {"ADOBE", "Adobe"},
	{"EDGECAST", "Edgecast"}, {"WIKIMEDIA", "Wikimedia"}, {"TWITCH", "Twitch"}, {"LINKEDIN", "LinkedIn"}, {"QUAD9", "Quad9"},
	{"ALIBABA", "Alibaba"}, {"TENCENT", "Tencent"}, {"BLIZZARD", "Blizzard"}, {"MOZILLA", "Mozilla"}, {"DISCORD", "Discord"},
}

func prettyOrg(s string) string {
	u := strings.ToUpper(s)
	for _, a := range orgAlias {
		if strings.HasPrefix(u, a.pre) {
			return a.name
		}
	}
	// "KUERZEL Klarname GmbH" -> "Klarname GmbH"
	if i := strings.IndexByte(s, ' '); i > 0 && s[:i] == strings.ToUpper(s[:i]) && len(s)-i > 4 {
		return strings.TrimSpace(strings.TrimPrefix(s[i+1:], "- "))
	}
	return s
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// scopeOf ordnet eine Adresse ein: loopback, lan, multicast oder internet.
func scopeOf(a netip.Addr) string {
	a = a.Unmap()
	switch {
	case !a.IsValid() || a.IsUnspecified():
		return "none"
	case a.IsLoopback():
		return "loopback"
	case a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return "multicast"
	case a.IsPrivate() || a.IsLinkLocalUnicast() || cgnat.Contains(a):
		return "lan"
	}
	return "internet"
}
