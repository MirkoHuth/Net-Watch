package main

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func testEngine(t *testing.T) *Engine {
	g, err := loadGeo()
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine(NewSim(), g, t.TempDir())
	e.profiles, _ = e.plat.FwProfiles()
	e.refreshRules(true)
	return e
}

func TestGeo(t *testing.T) {
	g, err := loadGeo()
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{"8.8.8.8": "US Google", "1.1.1.1": " Cloudflare", "160.79.104.10": "US Anthropic", "2a01:4f8:c0c::1": "DE Hetzner", "192.168.1.1": " "} {
		cc, asn, org := g.Lookup(netip.MustParseAddr(ip))
		t.Log(ip, cc, asn, org)
		w := strings.SplitN(want, " ", 2)
		if w[0] != "" && w[0] != cc || !strings.HasPrefix(org, w[1]) {
			t.Errorf("%s: %s %s", ip, cc, org)
		}
	}
	if r := g.Ranges(399358); len(r) == 0 {
		t.Error("keine Bereiche für Anthropic")
	} else {
		t.Log(r)
	}
}

func TestDecodeNet(t *testing.T) {
	loc := map[netip.Addr]bool{netip.MustParseAddr("192.168.1.5"): true}
	mk := func(da, sa string, dp, sp uint16) []byte {
		b := make([]byte, 8)
		binary.LittleEndian.PutUint32(b, 77)
		binary.LittleEndian.PutUint32(b[4:], 1400)
		b = append(b, netip.MustParseAddr(da).AsSlice()...)
		b = append(b, netip.MustParseAddr(sa).AsSlice()...)
		b = binary.BigEndian.AppendUint16(b, dp)
		return append(binary.BigEndian.AppendUint16(b, sp), make([]byte, 16)...)
	}
	for _, d := range [][]byte{mk("8.8.8.8", "192.168.1.5", 443, 5000), mk("192.168.1.5", "8.8.8.8", 5000, 443)} {
		k, n, sent, ok := decodeNet(11, d, loc)
		if !ok || sent || n != 1400 || k.PID != 77 || k.L.String() != "192.168.1.5:5000" || k.R.String() != "8.8.8.8:443" {
			t.Error(k, n, sent, ok)
		}
	}
	if _, _, _, ok := decodeNet(10, mk("127.0.0.1", "127.0.0.1", 1, 2), loc); ok {
		t.Error("Loopback gezählt")
	}
}

func hello(name string, pad int) []byte {
	sn := append([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0}, name...)
	binary.BigEndian.PutUint16(sn[2:], uint16(5+len(name)))
	binary.BigEndian.PutUint16(sn[4:], uint16(3+len(name)))
	binary.BigEndian.PutUint16(sn[7:], uint16(len(name)))
	ext := append([]byte{0, 51, byte(pad >> 8), byte(pad)}, make([]byte, pad)...)
	ext = append(ext, sn...)
	b := append([]byte{3, 3}, make([]byte, 32)...)
	b = append(b, 0, 0, 2, 0x13, 1, 1, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(ext)))
	b = append(b, ext...)
	b = append([]byte{1, 0, byte(len(b) >> 8), byte(len(b))}, b...)
	return append([]byte{0x16, 3, 1, byte(len(b) >> 8), byte(len(b))}, b...)
}

func TestSNI(t *testing.T) {
	pkt := func(seq uint32, d []byte) []byte {
		p := make([]byte, 40)
		p[0], p[9], p[32] = 0x45, 6, 0x50
		copy(p[16:], []byte{9, 9, 9, 9})
		binary.BigEndian.PutUint16(p[20:], 5555)
		binary.BigEndian.PutUint16(p[22:], 443)
		binary.BigEndian.PutUint32(p[24:], seq)
		return append(p, d...)
	}
	var s sniReader
	if _, n := s.packet(pkt(1, hello("example.org", 10))); n != "example.org" {
		t.Error("einfach:", n)
	}
	h := hello("grosse.example.org", 1700)
	if _, n := s.packet(pkt(100, h[:1400])); n != "" {
		t.Error("zu früh")
	}
	if ip, n := s.packet(pkt(1500, h[1400:])); n != "grosse.example.org" || ip.String() != "9.9.9.9" {
		t.Error("geteilt:", n)
	}
	for i := range h { // darf bei Müll nicht abstürzen
		parseSNI(h[:i])
		x := append([]byte{}, h...)
		x[i] ^= 0xff
		parseSNI(x)
	}
}

func Test5157(t *testing.T) {
	x := `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>5157</EventID></System><EventData><Data Name='ProcessID'>1</Data><Data Name='Application'>\device\harddiskvolume3\a.exe</Data><Data Name='Direction'>%%14592</Data><Data Name='SourceAddress'>10.0.0.9</Data><Data Name='SourcePort'>5000</Data><Data Name='DestAddress'>10.0.0.2</Data><Data Name='DestPort'>445</Data><Data Name='Protocol'>6</Data></EventData></Event>`
	b, ok := parse5157(x)
	if !ok || b.Out || b.Port != 445 || b.Remote.Addr().String() != "10.0.0.9" || b.Proto != "TCP" {
		t.Error(b, ok)
	}
}

func TestRules(t *testing.T) {
	e := testEngine(t)
	bad := []RuleReq{{Block: true, Dir: "out"}, {Block: true, Where: "addr", Addrs: []string{"300.1.1.1"}}, {Ports: "0"}, {Ports: "70000"}, {Ports: "80-20"}, {Ports: "a"}, {App: "firefox"}, {Where: "addr"}}
	for _, q := range bad {
		if _, err := e.build(q); err == nil {
			t.Errorf("akzeptiert: %+v", q)
		}
	}
	r, err := e.build(RuleReq{Name: "X", Block: true, App: `C:\a.exe`, Dir: "both", Where: "internet", Ports: "80, 443"})
	if err != nil || len(r) != 2 || r[0].Name == r[1].Name || r[0].RemotePorts != "80,443" || r[1].LocalPorts != "80,443" || r[0].Proto != "TCP" {
		t.Errorf("%+v %v", r, err)
	}
	n1, _ := e.addRules(RuleReq{Name: "Double", Block: true, App: `C:\a.exe`, Dir: "out"})
	n2, _ := e.addRules(RuleReq{Name: "Double", Block: true, App: `C:\a.exe`, Dir: "out", Minutes: 5})
	if n1.([]string)[0] == n2.([]string)[0] {
		t.Error("Name nicht eindeutig")
	}
	if e.blockState(`c:\A.EXE`) != "alles" {
		t.Error("Sperre nicht erkannt")
	}
	e.st.Expiry[n2.([]string)[0]] = 1
	e.expireRules()
	c := 0
	for _, r := range e.rules {
		if strings.Contains(r.Name, "Double") {
			c++
		}
	}
	if c != 1 {
		t.Error("Ablauf:", c)
	}
	if _, err := e.setLock(true); err != nil || !e.lockdown() {
		t.Error("Stopp")
	}
	if _, err := e.setLock(false); err != nil || e.lockdown() {
		t.Error("Stopp aufheben")
	}
	// Fremde Regeln dürfen nicht löschbar sein
	if _, err := e.Call("fw.delete", []byte(`{"key":"Steam"}`)); err == nil {
		t.Error("fremde Regel gelöscht")
	}
}

func TestExposure(t *testing.T) {
	e := testEngine(t)
	e.Tick(time.Now())
	got := map[string]string{}
	for _, p := range e.ports() {
		got[p["proto"].(string)+itoa(p["port"].(uint16))] = p["level"].(string)
	}
	for k, w := range map[string]string{"TCP445": "lan", "TCP135": "geschuetzt", "TCP11434": "lokal", "TCP27036": "offen"} {
		if got[k] != w {
			t.Errorf("%s: %s statt %s", k, got[k], w)
		}
	}
}

func itoa(n uint16) string { return strings.TrimSpace(string(appendInt(nil, n))) }
func appendInt(b []byte, n uint16) []byte {
	if n >= 10 {
		b = appendInt(b, n/10)
	}
	return append(b, byte('0'+n%10))
}

func TestDetect(t *testing.T) {
	if _, ok := regular([]int64{0, 60, 120, 181, 240, 300, 361, 420, 480}); !ok {
		t.Error("Takt nicht erkannt")
	}
	if _, ok := regular([]int64{0, 60, 65, 181, 190, 300, 500, 520, 900}); ok {
		t.Error("Fehlalarm")
	}
	e := testEngine(t)
	e.st.Born -= 86400
	e.st.Settings.Blocklist = true
	e.threats = parseThreats(strings.NewReader("# x\n0.0.0.0/8\n192.168.0.0/16\n45.95.147.0/24\n1.2.3.4\n"))
	if len(e.threats) != 2 {
		t.Fatal(e.threats)
	}
	s := e.plat.(*Sim)
	s.h = Hooks{Traffic: e.onTraffic, DNS: e.onDNS, Blocked: e.onBlocked}
	for _, x := range simTargets {
		s.open(x)
	}
	go e.fileWorker()
	e.Tick(time.Now())
	time.Sleep(200 * time.Millisecond)
	e.Tick(time.Now())
	kinds := map[string]int{}
	e.mu.Lock()
	for _, a := range e.st.Alerts {
		kinds[a.Kind]++
		t.Log(a.Sev, a.Title, "|", a.Text)
	}
	e.mu.Unlock()
	for _, k := range []string{"threat", "port", "temp", "new"} {
		if kinds[k] == 0 {
			t.Error("fehlt:", k)
		}
	}
	e.Stop()
	if st := e.store.Load(); len(st.Alerts) == 0 || len(st.Apps) == 0 {
		t.Error("Speichern")
	}
	// Datenmenge landet in Verbindung, App und Verlauf
	e2 := testEngine(t)
	k := FlowKey{Proto: "TCP", L: netip.MustParseAddrPort("192.168.1.5:5000"), R: netip.MustParseAddrPort("8.8.8.8:443"), PID: 4120}
	e2.onTraffic(k, 1000, false)
	e2.onTraffic(k, 200, true)
	e2.Tick(time.Now())
	u := e2.usage(24)
	if r := u["apps"].([]useRow); len(r) != 1 || r[0].Dn != 1000 || r[0].Up != 200 {
		t.Error(r)
	}
	if r := e2.usage(168)["apps"].([]useRow); len(r) != 1 || r[0].Dn != 1000 {
		t.Error(r)
	}
}

func TestLanNames(t *testing.T) {
	e := testEngine(t)
	e.checkGateway()
	s := e.plat.(*Sim)
	s.h = Hooks{Traffic: e.onTraffic, DNS: e.onDNS, Blocked: e.onBlocked}
	mk := func(l, r string) *Conn {
		return e.newConn(RawConn{Proto: "UDP", L: netip.MustParseAddrPort(l), R: netip.MustParseAddrPort(r), PID: 4120}, "x", time.Now())
	}
	e.onDNS(1, "wpad", []netip.Addr{netip.MustParseAddr("192.168.178.1")}, true)
	e.onDNS(1, "lamp.fritz.box", []netip.Addr{netip.MustParseAddr("192.168.178.61")}, true)
	for _, r := range []string{"192.168.178.1:53", "[fdea::3ea6:2fff:fe11:2240]:53"} {
		if c := mk("192.168.178.42:50000", r); c.Host != "Router (FRITZ!Box)" || c.Cast {
			t.Error(r, c.Host, c.Cast)
		}
	}
	c := mk("192.168.178.42:5353", "[fe80::4ae1:e9ff:fea9:64f5]:5353")
	if c.Host != "lamp.fritz.box" || !c.Cast || c.In {
		t.Error(c.Host, c.Cast, c.In)
	}
}
