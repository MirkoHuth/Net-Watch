package main

import (
	"fmt"
	"math"
	"math/rand"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Sim ist eine Plattform mit erfundenen Daten: für den Demo-Modus
// (NetWatch.exe --demo) und zum Testen der Oberfläche.
type Sim struct {
	mu     sync.Mutex
	h      Hooks
	conns  []*simConn
	rules  []Rule
	prof   []FwProfile
	audit  bool
	auto   bool
	quit   chan struct{}
	rnd    *rand.Rand
	port   uint16
	killed map[uint32]bool
}

type simConn struct {
	raw  RawConn
	mode string
	born time.Time
	life time.Duration
	host string
}

type simProc struct {
	pid                 uint32
	path, desc, company string
	signed              int
	svc                 []string
}

var simProcs = []simProc{
	{4120, `C:\Program Files\Mozilla Firefox\firefox.exe`, "Firefox", "Mozilla Corporation", 1, nil},
	{5212, `C:\Users\Demo\AppData\Roaming\Spotify\Spotify.exe`, "Spotify", "Spotify AB", 1, nil},
	{6604, `C:\Program Files (x86)\Steam\steam.exe`, "Steam", "Valve Corporation", 1, nil},
	{7180, `C:\Users\Demo\AppData\Local\Discord\app-1.0\Discord.exe`, "Discord", "Discord Inc.", 1, nil},
	{8044, `C:\Program Files\Microsoft VS Code\Code.exe`, "Visual Studio Code", "Microsoft Corporation", 1, nil},
	{9032, `C:\Program Files\Microsoft OneDrive\OneDrive.exe`, "Microsoft OneDrive", "Microsoft Corporation", 1, nil},
	{1420, `C:\Windows\System32\svchost.exe`, "Host Process for Windows Services", "Microsoft Corporation", 1, []string{"Dnscache", "wuauserv"}},
	{1104, `C:\Windows\System32\svchost.exe`, "Host Process for Windows Services", "Microsoft Corporation", 1, []string{"RpcSs", "SSDPSRV"}},
	{4, ``, "System", "", 1, nil},
	{9900, `C:\Users\Demo\AppData\Local\Temp\7zS4A\helper_x64.exe`, "", "", 2, nil},
	{7716, `C:\Users\Demo\AppData\Local\Programs\Ollama\ollama.exe`, "Ollama", "Ollama Inc.", 1, nil},
	{8810, `C:\Program Files\Thunderbird\thunderbird.exe`, "Thunderbird", "Mozilla Corporation", 1, nil},
}

type simTarget struct {
	pid   uint32
	proto string
	ip    string
	port  uint16
	host  string
	mode  string // stream, burst, idle, up, beat
}

var simTargets = []simTarget{
	{4120, "TCP", "142.250.185.78", 443, "www.youtube.com", "burst"},
	{4120, "UDP", "173.194.187.41", 443, "rr4---sn-4g5e6nzz.googlevideo.com", "stream"},
	{4120, "TCP", "104.16.132.229", 443, "www.cloudflare.com", "burst"},
	{4120, "TCP", "151.101.13.140", 443, "www.reddit.com", "burst"},
	{4120, "TCP", "142.250.184.194", 443, "securepubads.g.doubleclick.net", "idle"},
	{4120, "TCP", "185.15.59.224", 443, "de.wikipedia.org", "burst"},
	{4120, "TCP", "2.16.106.10", 443, "www.tagesschau.de", "burst"},
	{5212, "TCP", "35.186.224.25", 443, "audio-fa.scdn.co", "stream"},
	{5212, "TCP", "104.199.65.124", 4070, "ap-gew1.spotify.com", "idle"},
	{6604, "TCP", "155.133.226.70", 27017, "cm.steampowered.com", "idle"},
	{6604, "TCP", "23.45.12.7", 443, "cdn.steamcontent.com", "stream"},
	{7180, "TCP", "162.159.135.232", 443, "gateway.discord.gg", "idle"},
	{7180, "UDP", "66.22.196.12", 50004, "", "beat"},
	{8044, "TCP", "20.189.173.10", 443, "eu-mobile.events.data.microsoft.com", "idle"},
	{8044, "TCP", "140.82.121.4", 443, "github.com", "burst"},
	{8044, "TCP", "160.79.104.10", 443, "api.anthropic.com", "burst"},
	{9032, "TCP", "13.107.42.12", 443, "api.onedrive.com", "up"},
	{1420, "UDP", "192.168.178.1", 53, "fritz.box", "beat"},
	{1420, "TCP", "2.18.64.200", 80, "ctldl.windowsupdate.com", "burst"},
	{1420, "UDP", "239.255.255.250", 1900, "", "beat"},
	{4, "TCP", "192.168.178.20", 445, "nas.fritz.box", "idle"},
	{4120, "TCP", "192.168.178.35", 8123, "homeassistant.fritz.box", "beat"},
	{8810, "TCP", "212.227.17.170", 993, "imap.gmx.net", "idle"},
	{8810, "TCP", "2a01:4f8:c0c:1234::2", 993, "mail.beispiel.de", "idle"},
	{4120, "UDP", "192.168.178.60", 5353, "iphone.fritz.box", "cast"},
	{4120, "UDP", "192.168.178.61", 5353, "lamp.fritz.box", "cast"},
	{4120, "UDP", "192.168.178.62", 5353, "tv.fritz.box", "cast"},
	{4120, "UDP", "fe80::4ae1:e9ff:fea9:64f5", 5353, "", "cast"},
	{4120, "UDP", "fdea::3ea6:2fff:fe11:2240", 53, "wpad", "beat"},
	{9900, "TCP", "45.95.147.200", 4444, "", "beat"},
	{4120, "TCP", "210.152.243.234", 443, "www.example.jp", "burst"},
	{4120, "TCP", "200.147.3.157", 443, "www.uol.com.br", "burst"},
}

var simListen = []RawConn{
	{Proto: "TCP", L: netip.MustParseAddrPort("0.0.0.0:445"), PID: 4}, {Proto: "TCP", L: netip.MustParseAddrPort("[::]:445"), PID: 4},
	{Proto: "TCP", L: netip.MustParseAddrPort("0.0.0.0:135"), PID: 1104}, {Proto: "TCP", L: netip.MustParseAddrPort("127.0.0.1:11434"), PID: 7716},
	{Proto: "TCP", L: netip.MustParseAddrPort("0.0.0.0:27036"), PID: 6604}, {Proto: "TCP", L: netip.MustParseAddrPort("0.0.0.0:57621"), PID: 5212},
	{Proto: "UDP", L: netip.MustParseAddrPort("0.0.0.0:5353"), PID: 4120}, {Proto: "UDP", L: netip.MustParseAddrPort("0.0.0.0:1900"), PID: 1104},
}

func NewSim() *Sim {
	s := &Sim{quit: make(chan struct{}), rnd: rand.New(rand.NewSource(7)), port: 50100, killed: map[uint32]bool{},
		prof: []FwProfile{{1, "Domain", true, false, true, false}, {2, "Private", true, true, true, false}, {4, "Public", true, false, true, false}}}
	add := func(r Rule) { r.Key = ruleKey(r); s.rules = append(s.rules, r) }
	add(Rule{Name: "File and Printer Sharing (SMB-In)", App: "System", On: true, Proto: "TCP", LocalPorts: "445", Remote: "LocalSubnet", Profiles: 2, Group: "File and Printer Sharing"})
	add(Rule{Name: "Steam", App: `C:\Program Files (x86)\Steam\steam.exe`, On: true, Remote: "*", Profiles: 7})
	add(Rule{Name: "Firefox", App: `C:\Program Files\Mozilla Firefox\firefox.exe`, On: true, Proto: "UDP", Remote: "*", Profiles: 2})
	add(Rule{Name: "Core Networking - DNS (UDP-Out)", App: `C:\Windows\System32\svchost.exe`, Service: "dnscache", Out: true, On: true, Proto: "UDP", RemotePorts: "53", Remote: "*", Profiles: 7, Group: "Core Networking"})
	add(Rule{Name: "Remote Desktop - User Mode (TCP-In)", App: `C:\Windows\System32\svchost.exe`, Service: "termservice", Proto: "TCP", LocalPorts: "3389", Remote: "*", Profiles: 7, Group: "Remote Desktop"})
	add(Rule{Name: "Xbox", Package: "S-1-15-2-1", On: true, Remote: "*", Profiles: 7})
	add(Rule{Name: rulePrefix + "Block Discord", App: `C:\Users\Demo\AppData\Local\Discord\app-1.0\DiscordPTB.exe`, Out: true, Block: true, On: true, Remote: "*", Profiles: 7, Group: ruleGroup})
	return s
}

func (s *Sim) Info() map[string]any {
	return map[string]any{"admin": true, "traffic": true, "demo": true, "home": "DE", "host": "DEMO-PC", "sniffOK": true}
}

func (s *Sim) Start(h Hooks) []string {
	s.h = h
	for _, t := range simTargets {
		if t.host != "" {
			h.DNS(t.pid, t.host, []netip.Addr{netip.MustParseAddr(t.ip)}, true)
		}
	}
	for i := range simTargets {
		s.open(simTargets[i])
	}
	go s.run()
	return nil
}

func (s *Sim) open(t simTarget) {
	s.port++
	l := netip.MustParseAddr("192.168.178.42")
	r := netip.MustParseAddr(t.ip)
	if r.Is6() {
		l = netip.MustParseAddr("2003:c1:4f0a:7700::42")
	}
	st := "ESTABLISHED"
	if t.proto == "UDP" {
		st = "UDP"
	}
	lp := s.port
	if t.mode == "cast" {
		lp = t.port
	}
	life := time.Duration(20+s.rnd.Intn(240)) * time.Second
	if t.mode == "stream" || t.mode == "up" {
		life = time.Hour
	}
	s.conns = append(s.conns, &simConn{raw: RawConn{Proto: t.proto, L: netip.AddrPortFrom(l, lp), R: netip.AddrPortFrom(r, t.port), State: st, PID: t.pid}, mode: t.mode, born: time.Now(), life: life, host: t.host})
}

func (s *Sim) blocked(c *simConn) bool {
	p := s.Proc(c.raw.PID).Path
	for _, r := range s.rules {
		if !r.On || !r.Block || !r.Out {
			continue
		}
		if r.App != "" && !strings.EqualFold(r.App, p) {
			continue
		}
		if r.Remote != "*" && !strings.Contains(r.Remote, c.raw.R.Addr().String()) {
			continue
		}
		return true
	}
	return false
}

func (s *Sim) run() {
	t := time.NewTicker(200 * time.Millisecond)
	for n := 0; ; n++ {
		select {
		case <-s.quit:
			return
		case <-t.C:
		}
		s.mu.Lock()
		now := float64(time.Now().UnixMilli()) / 1000
		keep := make([]*simConn, 0, len(s.conns))
		var again []simTarget
		for i, c := range s.conns {
			if s.killed[c.raw.PID] {
				continue
			}
			if s.blocked(c) {
				if n%10 == 0 && s.audit {
					s.h.Blocked(BlockedEvent{App: s.Proc(c.raw.PID).Path, Out: true, Proto: c.raw.Proto, Local: c.raw.L, Remote: c.raw.R, Port: c.raw.R.Port()})
				}
				keep = append(keep, c)
				continue
			}
			if time.Since(c.born) > c.life && len(s.conns) < 60 {
				for _, t := range simTargets {
					if t.pid == c.raw.PID && t.port == c.raw.R.Port() && t.ip == c.raw.R.Addr().String() {
						again = append(again, t)
						break
					}
				}
				continue
			}
			keep = append(keep, c)
			var d, u float64
			ph := float64(i)
			switch c.mode {
			case "stream":
				d = 260e3 * (1 + math.Sin(now/7+ph)) * (0.6 + s.rnd.Float64())
				u = d / 45
			case "up":
				u = 90e3 * math.Max(0, math.Sin(now/19)) * s.rnd.Float64() * 2
				d = u / 30
			case "burst":
				if s.rnd.Float64() < 0.05 {
					d, u = 180e3*s.rnd.Float64(), 9e3*s.rnd.Float64()
				}
			case "beat", "cast":
				if s.rnd.Float64() < 0.12 {
					d, u = 900*s.rnd.Float64(), 600*s.rnd.Float64()
				}
			default:
				if s.rnd.Float64() < 0.03 {
					d, u = 4e3*s.rnd.Float64(), 2e3*s.rnd.Float64()
				}
			}
			k := FlowKey{Proto: c.raw.Proto, L: c.raw.L, R: c.raw.R, PID: c.raw.PID}
			if d >= 1 {
				s.h.Traffic(k, uint32(d), false)
			}
			if u >= 1 {
				s.h.Traffic(k, uint32(u), true)
			}
		}
		s.conns = keep
		for _, t := range again {
			s.open(t)
		}
		s.mu.Unlock()
	}
}

func (s *Sim) Stop() { close(s.quit) }
func (s *Sim) Conns() ([]RawConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []RawConn
	for _, l := range simListen {
		l.State = "LISTEN"
		out = append(out, l)
	}
	for _, c := range s.conns {
		if c.raw.Proto == "TCP" && !s.blocked(c) {
			out = append(out, c.raw)
		}
	}
	return out, nil
}
func (s *Sim) Proc(pid uint32) ProcInfo {
	for _, p := range simProcs {
		if p.pid == pid {
			n := baseName(p.path)
			return ProcInfo{Path: p.path, Name: n, Services: p.svc}
		}
	}
	return ProcInfo{}
}
func (s *Sim) File(path string) FileInfo {
	for _, p := range simProcs {
		if p.path == path {
			return FileInfo{Desc: p.desc, Company: p.company, Signed: p.signed}
		}
	}
	return FileInfo{}
}
func (s *Sim) Gateway() (string, string) { return "192.168.178.1", "3c:a6:2f:11:22:33" }
func (s *Sim) Neighbors() map[string]string {
	return map[string]string{"3c:a6:2f:11:22:33": "192.168.178.1", "48:e1:e9:a9:64:f5": "192.168.178.61"}
}
func (s *Sim) Kill(pid uint32) error { s.mu.Lock(); s.killed[pid] = true; s.mu.Unlock(); return nil }
func (s *Sim) CloseConn(c RawConn) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, x := range s.conns {
		if x.raw.L == c.L && x.raw.R == c.R {
			s.conns = append(s.conns[:i:i], s.conns[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("The connection no longer exists")
}
func (s *Sim) OpenPath(string) error            { return nil }
func (s *Sim) FwProfiles() ([]FwProfile, error) { return append([]FwProfile{}, s.prof...), nil }
func (s *Sim) FwRules() ([]Rule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Rule{}, s.rules...), nil
}
func (s *Sim) FwAdd(r Rule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r.Key = ruleKey(r)
	s.rules = append(s.rules, r)
	return nil
}
func (s *Sim) FwDelete(n string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range s.rules {
		if r.Name == n {
			s.rules = append(s.rules[:i:i], s.rules[i+1:]...)
			return nil
		}
	}
	return nil
}
func (s *Sim) FwSetOn(k string, on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.rules {
		if s.rules[i].Key == k {
			s.rules[i].On = on
			return nil
		}
	}
	return fmt.Errorf("Rule not found")
}
func (s *Sim) FwProfileOn(id int) error {
	for i := range s.prof {
		if s.prof[i].ID == id {
			s.prof[i].On = true
		}
	}
	return nil
}
func (s *Sim) FwBackup(string) error      { return nil }
func (s *Sim) AuditOn() bool              { return s.audit }
func (s *Sim) SetAudit(on bool) error     { s.audit = on; return nil }
func (s *Sim) SetSniff(bool) error        { return nil }
func (s *Sim) Autostart() bool            { return s.auto }
func (s *Sim) SetAutostart(on bool) error { s.auto = on; return nil }
