package main

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"log"
	"net"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Conn struct {
	ID      string
	Raw     RawConn
	App     string
	Host    string
	HostSrc string
	CC, Org string
	ASN     uint32
	Scope   string
	Purpose string
	In      bool
	Cast    bool // Rundruf im Heimnetz (Gerätesuche), kein gezielter Zugriff
	Threat  bool
	First   time.Time
	Last    time.Time
	Closed  time.Time
	Dn, Up  uint64
	RDn     uint64
	RUp     uint64
}

type App struct {
	Key, Name, Path string
	Services        []string
	File            FileInfo
	fileDone        bool
	Dn, Up          uint64 // seit Programmstart von Net Watch
	RDn, RUp        uint64
	Spark           []uint64
	PIDs            map[uint32]bool
	up5             []uint64 // Versand der letzten 300 s, sekundengenau
	up5Sum          uint64
	unsignedSeen    bool
}

type hostName struct {
	name string
	src  string // dns, sni, ptr
	at   time.Time
}

type blockedRow struct {
	App   string `json:"app"`
	Path  string `json:"path"`
	Out   bool   `json:"out"`
	Proto string `json:"proto"`
	IP    string `json:"ip"`
	Host  string `json:"host"`
	CC    string `json:"cc"`
	Org   string `json:"org"`
	Port  uint16 `json:"port"`
	Count int    `json:"count"`
	Last  int64  `json:"last"`
}

type flowVal struct {
	n   [2]uint64 // Empfang, Versand
	pid uint32
}

type procEntry struct {
	info ProcInfo
	at   time.Time
}

type Engine struct {
	plat  Platform
	geo   *GeoDB
	store *Store

	mu       sync.Mutex
	st       *State
	conns    map[string]*Conn
	listen   []*Conn
	apps     map[string]*App
	procs    map[uint32]procEntry
	names    map[netip.Addr]hostName
	ptrAsked map[netip.Addr]bool
	series   [][2]uint64 // Gesamtrate je Sekunde, max. 600
	blocked  []*blockedRow
	profiles []FwProfile
	rules    []Rule
	rulesOK  bool
	fwErr    string
	fwRev    int
	alertRev int
	warnings []string
	threats  []netip.Prefix
	threatAt int64
	started  time.Time
	gwIP     netip.Addr
	gwMAC    string
	neigh    map[string]netip.Addr
	det      detector

	tmu     sync.Mutex
	traffic map[FlowKey]*flowVal

	ptrQ  chan netip.Addr
	fileQ chan string
	quit  chan struct{}
	once  sync.Once

	OnTick  func([]byte)
	OnAlert func(*Alert)
}

func NewEngine(p Platform, g *GeoDB, dir string) *Engine {
	e := &Engine{plat: p, geo: g, store: &Store{dir: dir},
		conns: map[string]*Conn{}, apps: map[string]*App{}, procs: map[uint32]procEntry{}, names: map[netip.Addr]hostName{},
		ptrAsked: map[netip.Addr]bool{}, traffic: map[FlowKey]*flowVal{}, ptrQ: make(chan netip.Addr, 512), fileQ: make(chan string, 512),
		quit: make(chan struct{}), started: time.Now()}
	e.st = e.store.Load()
	e.det.init()
	return e
}

func (e *Engine) Start() {
	e.warnings = e.plat.Start(Hooks{Traffic: e.onTraffic, DNS: e.onDNS, Blocked: e.onBlocked})
	if e.st.Settings.Sniff {
		if err := e.plat.SetSniff(true); err != nil {
			e.warnings = append(e.warnings, "TLS names: "+err.Error())
		}
	}
	for i := 0; i < 6; i++ {
		go e.ptrWorker()
	}
	go e.fileWorker()
	go e.fwLoop()
	go e.threatLoop()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		n := 0
		for {
			select {
			case <-e.quit:
				return
			case <-t.C:
				e.Tick(time.Now())
				if n++; n%60 == 0 {
					e.Save()
				}
				if n == 300 {
					e.logNames()
				}
				if n%15 == 2 {
					e.checkGateway()
				}
			}
		}
	}()
}

// logNames notiert nur Anzahlen, keine Namen.
func (e *Engine) logNames() {
	e.mu.Lock()
	defer e.mu.Unlock()
	c := map[string]int{}
	for _, x := range e.conns {
		if x.Scope == "internet" {
			c["src:"+x.HostSrc]++
		}
	}
	log.Printf("Name sources of internet connections: %v, %d names known", c, len(e.names))
}

func (e *Engine) Stop() {
	e.once.Do(func() {
		close(e.quit)
		e.plat.Stop()
		e.Save()
	})
}

func (e *Engine) Save() {
	e.mu.Lock()
	cut := time.Now().Add(-time.Duration(max(1, e.st.Settings.KeepDays))*24*time.Hour).Unix() / 3600
	for h := range e.st.Hours {
		if h < cut {
			delete(e.st.Hours, h)
		}
	}
	for h, u := range e.st.Hosts {
		if h < cut {
			delete(e.st.Hosts, h)
		} else if len(u) > 200 {
			trimUsage(u, 150)
		}
	}
	b, err := json.Marshal(e.st)
	e.mu.Unlock()
	if err == nil {
		_ = e.store.Save(b)
	}
}

func trimUsage(u Usage, keep int) {
	type kv struct {
		k string
		n uint64
	}
	var l []kv
	for k, v := range u {
		if k != "Other" {
			l = append(l, kv{k, v[0] + v[1]})
		}
	}
	sort.Slice(l, func(i, j int) bool { return l[i].n > l[j].n })
	rest := u["Other"]
	for _, x := range l[min(keep, len(l)):] {
		rest[0] += u[x.k][0]
		rest[1] += u[x.k][1]
		delete(u, x.k)
	}
	u["Other"] = rest
}

// ---- Ereignisse aus der Plattform ----

func (e *Engine) onTraffic(k FlowKey, n uint32, sent bool) {
	pid := k.PID
	if k.Proto == "TCP" {
		k.PID = 0
	}
	e.tmu.Lock()
	c := e.traffic[k]
	if c == nil {
		c = &flowVal{}
		e.traffic[k] = c
	}
	if pid != 0 {
		c.pid = pid
	}
	if sent {
		c.n[1] += uint64(n)
	} else {
		c.n[0] += uint64(n)
	}
	e.tmu.Unlock()
}

func (e *Engine) onDNS(pid uint32, name string, ips []netip.Addr, ok bool) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	// Windows sucht mit diesen Namen nach Proxy und Tunneln, so heißt kein Gerät
	if name == "wpad" || strings.HasPrefix(name, "wpad.") || name == "isatap" || strings.HasPrefix(name, "isatap.") {
		return
	}
	if name == "" || strings.HasSuffix(name, ".arpa") {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	for _, ip := range ips {
		e.setName(ip.Unmap(), name, "dns", now)
	}
	if !ok {
		e.det.dnsFail(e, pid, name, now)
	}
}

func (e *Engine) onSNI(ip netip.Addr, name string) {
	e.mu.Lock()
	e.setName(ip.Unmap(), strings.ToLower(name), "sni", time.Now())
	e.mu.Unlock()
}

func (e *Engine) setName(ip netip.Addr, name, src string, now time.Time) {
	if scopeOf(ip) == "none" || scopeOf(ip) == "loopback" {
		return
	}
	if old, ok := e.names[ip]; ok && src == "ptr" && old.src != "ptr" {
		return
	}
	e.names[ip] = hostName{name, src, now}
	for _, c := range e.conns {
		if c.Raw.R.Addr() == ip && (c.Host == "" || c.HostSrc == "ptr" || c.HostSrc == "mac") && c.HostSrc != "router" {
			c.Host, c.HostSrc = name, src
			c.Purpose = purposeOf(name, c.svcPort())
		}
	}
	if len(e.names) > 20000 {
		for k, v := range e.names {
			if now.Sub(v.at) > 2*time.Hour {
				delete(e.names, k)
				delete(e.ptrAsked, k)
			}
		}
	}
}

// Ports, auf denen Geräte sich per Rundruf im ganzen Heimnetz melden.
var castPorts = map[uint16]bool{5353: true, 5355: true, 1900: true, 3702: true, 137: true, 138: true}

func (c *Conn) svcPort() uint16 {
	if c.Cast {
		if castPorts[c.Raw.R.Port()] {
			return c.Raw.R.Port()
		}
		return c.Raw.L.Port()
	}
	if c.In {
		return c.Raw.L.Port()
	}
	return c.Raw.R.Port()
}

func (e *Engine) onBlocked(b BlockedEvent) {
	ip := b.Remote.Addr().Unmap()
	sc := scopeOf(ip)
	if sc == "loopback" || sc == "none" {
		return
	}
	cc, _, org := e.geo.Lookup(ip)
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now().Unix()
	host := e.names[ip].name
	for _, r := range e.blocked {
		if r.Path == b.App && r.IP == ip.String() && r.Port == b.Port && r.Out == b.Out && r.Proto == b.Proto {
			r.Count++
			r.Last = now
			if host != "" {
				r.Host = host
			}
			return
		}
	}
	e.blocked = append(e.blocked, &blockedRow{App: baseName(b.App), Path: b.App, Out: b.Out, Proto: b.Proto, IP: ip.String(), Host: host, CC: cc, Org: org, Port: b.Port, Count: 1, Last: now})
	if len(e.blocked) > 500 {
		sort.Slice(e.blocked, func(i, j int) bool { return e.blocked[i].Last > e.blocked[j].Last })
		e.blocked = e.blocked[:400]
	}
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	if p == "" {
		return "System"
	}
	return p
}

// ---- Hintergrundarbeiten ----

func (e *Engine) ptrWorker() {
	for {
		select {
		case <-e.quit:
			return
		case ip := <-e.ptrQ:
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			n, err := net.DefaultResolver.LookupAddr(ctx, ip.String())
			cancel()
			if err == nil && len(n) > 0 {
				e.mu.Lock()
				e.setName(ip, strings.TrimSuffix(n[0], "."), "ptr", time.Now())
				e.mu.Unlock()
			}
		}
	}
}

func (e *Engine) fileWorker() {
	for {
		select {
		case <-e.quit:
			return
		case key := <-e.fileQ:
			e.mu.Lock()
			a := e.apps[key]
			path := ""
			if a != nil {
				path = a.Path
			}
			e.mu.Unlock()
			if a == nil || path == "" {
				continue
			}
			fi := e.plat.File(path)
			e.mu.Lock()
			a.File, a.fileDone = fi, true
			if fi.Desc != "" {
				a.Name = fi.Desc
				if m := e.st.Apps[key]; m != nil {
					m.Name = fi.Desc
				}
			}
			e.det.fileKnown(e, a)
			e.mu.Unlock()
		}
	}
}

func (e *Engine) fwLoop() {
	tick := 0
	for {
		p, err := e.plat.FwProfiles()
		e.mu.Lock()
		if err != nil {
			e.fwErr = err.Error()
		} else {
			e.fwErr = ""
			if len(p) != len(e.profiles) || fmt.Sprint(p) != fmt.Sprint(e.profiles) {
				e.fwRev++
			}
			e.profiles = p
			e.det.profiles(e, p)
		}
		e.mu.Unlock()
		if tick%9 == 0 {
			e.refreshRules(false)
			e.expireRules()
		}
		tick++
		select {
		case <-e.quit:
			return
		case <-time.After(10 * time.Second):
		}
	}
}

func (e *Engine) refreshRules(own bool) {
	t0 := time.Now()
	r, err := e.plat.FwRules()
	e.mu.Lock()
	defer e.mu.Unlock()
	if err != nil {
		log.Println("Firewall rules cannot be read:", err)
		e.fwErr = err.Error()
		return
	}
	for i := range r {
		r[i].Mine = r[i].Group == ruleGroup
		r[i].Expires = e.st.Expiry[r[i].Name]
	}
	if !e.rulesOK {
		log.Printf("%d firewall rules read in %v", len(r), time.Since(t0).Round(time.Millisecond))
	}
	if e.rulesOK && !own {
		e.det.ruleDiff(e, e.rules, r)
	}
	e.rules, e.rulesOK = r, true
	e.fwRev++
}

func (e *Engine) expireRules() {
	now := time.Now().Unix()
	e.mu.Lock()
	var due []string
	for n, t := range e.st.Expiry {
		if t > 0 && t <= now {
			due = append(due, n)
		}
	}
	e.mu.Unlock()
	for _, n := range due {
		if e.plat.FwDelete(n) == nil {
			e.mu.Lock()
			delete(e.st.Expiry, n)
			e.mu.Unlock()
		}
	}
	if len(due) > 0 {
		e.refreshRules(true)
	}
}

func (e *Engine) checkGateway() {
	ip, mac := e.plat.Gateway()
	if ip == "" || mac == "" {
		return
	}
	near := e.plat.Neighbors()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.det.gateway(e, ip, mac)
	e.gwIP, _ = netip.ParseAddr(ip)
	e.gwMAC = mac
	e.neigh = map[string]netip.Addr{}
	for m, a := range near {
		if x, err := netip.ParseAddr(a); err == nil {
			e.neigh[m] = x
		}
	}
	for _, c := range e.conns {
		if c.Scope == "lan" {
			e.lanName(c)
		}
	}
}

// eui64 liest die MAC-Adresse aus einer IPv6-Adresse, sofern sie darin steckt.
func eui64(a netip.Addr) string {
	if !a.Is6() || a.Is4In6() {
		return ""
	}
	b := a.As16()
	if b[11] != 0xff || b[12] != 0xfe {
		return ""
	}
	return net.HardwareAddr{b[8] ^ 2, b[9], b[10], b[13], b[14], b[15]}.String()
}

func (e *Engine) isRouter(a netip.Addr) bool {
	if a == e.gwIP && a.IsValid() {
		return true
	}
	// Router nutzen je Anschluss leicht verschiedene MACs: letzte Stelle ignorieren
	m := eui64(a)
	return m != "" && len(e.gwMAC) == 17 && m[:15] == e.gwMAC[:15]
}

// lanName gibt Heimnetz-Geräten einen verständlichen Namen, auch wenn sie nur
// mit ihrer IPv6-Adresse auftauchen.
func (e *Engine) lanName(c *Conn) {
	ip := c.Raw.R.Addr()
	if e.isRouter(ip) {
		n := "Router"
		for _, h := range e.names {
			if h.name == "fritz.box" || strings.HasSuffix(h.name, ".fritz.box") {
				n = "Router (FRITZ!Box)"
				break
			}
		}
		c.Host, c.HostSrc = n, "router"
	} else if c.Host == "" {
		if v4, ok := e.neigh[eui64(ip)]; ok && e.names[v4].name != "" {
			c.Host, c.HostSrc = e.names[v4].name, "mac"
		}
	}
}

// ---- Sekundentakt ----

func connID(r RawConn) string {
	h := fnv.New64a()
	fmt.Fprintf(h, "%s|%v|%v", r.Proto, r.L, r.R)
	if r.Proto == "UDP" {
		fmt.Fprintf(h, "|%d", r.PID)
	}
	return fmt.Sprintf("%x", h.Sum64())
}

func (e *Engine) app(pid uint32, now time.Time) *App {
	pe, ok := e.procs[pid]
	if !ok || now.Sub(pe.at) > 30*time.Second {
		if pi := e.plat.Proc(pid); pi.Name != "" || !ok {
			pe.info = pi
		}
		pe.at = now
		e.procs[pid] = pe
	}
	pi := pe.info
	if pi.Name == "" {
		pi.Name = "Ended process"
		if pid == 4 {
			pi.Name = "System"
		}
	}
	key := strings.ToLower(pi.Path)
	if key == "" {
		key = "#" + strings.ToLower(pi.Name)
	}
	a := e.apps[key]
	if a == nil {
		a = &App{Key: key, Name: pi.Name, Path: pi.Path, PIDs: map[uint32]bool{}}
		if pi.Path == "" {
			a.fileDone = true
			a.File.Signed = 1
			if pi.Name != "System" {
				a.File.Signed = 0
			}
		}
		e.apps[key] = a
		if a.Path != "" {
			select {
			case e.fileQ <- key:
			default:
			}
		}
	}
	a.PIDs[pid] = true
	for _, s := range pi.Services {
		if !has(a.Services, s) {
			a.Services = append(a.Services, s)
		}
	}
	return a
}

func has(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func (e *Engine) newConn(r RawConn, id string, now time.Time) *Conn {
	ip := r.R.Addr()
	c := &Conn{ID: id, Raw: r, First: now, Last: now, Scope: scopeOf(ip)}
	c.App = e.app(r.PID, now).Key
	if r.Proto == "TCP" {
		for _, l := range e.listen {
			if l.Raw.Proto == "TCP" && l.Raw.L.Port() == r.L.Port() && l.Raw.PID == r.PID {
				c.In = true
				break
			}
		}
	} else if c.Scope == "multicast" || c.Scope == "lan" && (castPorts[r.L.Port()] || castPorts[r.R.Port()]) {
		c.Cast = true
	} else if _, known := portPurpose[r.L.Port()]; known && r.R.Port() > 1023 {
		c.In = true
	}
	c.CC, c.ASN, c.Org = e.geo.Lookup(ip)
	if h, ok := e.names[ip]; ok {
		c.Host, c.HostSrc = h.name, h.src
	} else if e.st.Settings.ReverseDNS && (c.Scope == "internet" || c.Scope == "lan") && !e.ptrAsked[ip] {
		select {
		case e.ptrQ <- ip:
			e.ptrAsked[ip] = true
		default:
		}
	}
	if c.Scope == "lan" {
		e.lanName(c)
	}
	c.Purpose = purposeOf(c.Host, c.svcPort())
	if c.Scope == "internet" {
		c.Threat = e.isThreat(ip)
	}
	return c
}

func (e *Engine) Tick(now time.Time) {
	raw, err := e.plat.Conns()
	e.tmu.Lock()
	tr := e.traffic
	e.traffic = make(map[FlowKey]*flowVal, len(tr))
	e.tmu.Unlock()

	e.mu.Lock()
	for _, c := range e.conns {
		c.RDn, c.RUp = 0, 0
	}
	for _, a := range e.apps {
		a.RDn, a.RUp = 0, 0
	}
	if err == nil {
		var ls []*Conn
		old := map[string]*Conn{}
		for _, l := range e.listen {
			old[l.ID] = l
		}
		var est []RawConn
		for _, r := range raw {
			if r.State != "LISTEN" {
				est = append(est, r)
				continue
			}
			id := connID(r)
			l := old[id]
			if l == nil {
				l = &Conn{ID: id, Raw: r, First: now, App: e.app(r.PID, now).Key, Purpose: portPurpose[r.L.Port()]}
			}
			ls = append(ls, l)
		}
		e.listen = ls
		seen := map[string]bool{}
		for _, r := range est {
			id := connID(r)
			seen[id] = true
			c := e.conns[id]
			if c == nil {
				c = e.newConn(r, id, now)
				e.conns[id] = c
				e.det.newConn(e, c, now)
			} else if r.PID != 0 {
				c.Raw.State, c.Raw.PID = r.State, r.PID
			}
			c.Last = now
			if r.State == "TIME_WAIT" || r.State == "CLOSED" {
				if c.Closed.IsZero() {
					c.Closed = now
				}
			} else {
				c.Closed = time.Time{}
			}
		}
		for id, c := range e.conns {
			if c.Raw.Proto == "TCP" && !seen[id] && c.Closed.IsZero() {
				c.Closed = now
			}
		}
	}

	var totD, totU uint64
	hour := now.Unix() / 3600
	hu, hh := e.st.Hours[hour], e.st.Hosts[hour]
	if hu == nil {
		hu, hh = Usage{}, Usage{}
		e.st.Hours[hour], e.st.Hosts[hour] = hu, hh
	}
	for k, fv := range tr {
		n := fv.n
		if scopeOf(k.R.Addr()) == "loopback" {
			continue
		}
		r := RawConn{Proto: k.Proto, L: k.L, R: k.R, PID: fv.pid, State: "ESTABLISHED"}
		if k.Proto == "UDP" {
			r.State = "UDP"
		}
		id := connID(r)
		c := e.conns[id]
		if c == nil {
			c = e.newConn(r, id, now)
			if k.Proto == "TCP" {
				c.Closed = now // kürzer als ein Takt, war nie in der Verbindungstabelle
			}
			e.conns[id] = c
			e.det.newConn(e, c, now)
		}
		if c.Raw.PID == 0 && fv.pid != 0 {
			// Windows hat die Zuordnung schon gelöscht, das Ereignis kennt sie noch
			c.Raw.PID = fv.pid
			c.App = e.app(fv.pid, now).Key
		}
		c.Last = now
		c.Dn += n[0]
		c.Up += n[1]
		c.RDn, c.RUp = n[0], n[1]
		totD += n[0]
		totU += n[1]
		if a := e.apps[c.App]; a != nil {
			a.Dn += n[0]
			a.Up += n[1]
			a.RDn += n[0]
			a.RUp += n[1]
			v := hu[c.App]
			hu[c.App] = [2]uint64{v[0] + n[0], v[1] + n[1]}
			if m := e.st.Apps[c.App]; m == nil {
				e.st.Apps[c.App] = &AppMem{First: now.Unix(), Name: a.Name, Path: a.Path}
			}
		}
		t := c.target()
		v := hh[t]
		hh[t] = [2]uint64{v[0] + n[0], v[1] + n[1]}
	}
	for id, c := range e.conns {
		if c.Raw.Proto == "UDP" && now.Sub(c.Last) > 45*time.Second || !c.Closed.IsZero() && now.Sub(c.Closed) > 15*time.Second {
			delete(e.conns, id)
		}
	}
	e.series = append(e.series, [2]uint64{totD, totU})
	if len(e.series) > 600 {
		e.series = e.series[len(e.series)-600:]
	}
	for _, a := range e.apps {
		a.Spark = append(a.Spark, a.RDn+a.RUp)
		if len(a.Spark) > 60 {
			a.Spark = a.Spark[1:]
		}
		a.up5 = append(a.up5, a.RUp)
		a.up5Sum += a.RUp
		if len(a.up5) > 300 {
			a.up5Sum -= a.up5[0]
			a.up5 = a.up5[1:]
		}
	}
	if now.Unix()%30 == 0 {
		live := map[uint32]bool{}
		for _, c := range e.conns {
			live[c.Raw.PID] = true
		}
		for _, l := range e.listen {
			live[l.Raw.PID] = true
		}
		for pid := range e.procs {
			if !live[pid] {
				delete(e.procs, pid)
			}
		}
		for _, a := range e.apps {
			for pid := range a.PIDs {
				if !live[pid] {
					delete(a.PIDs, pid)
				}
			}
		}
	}
	e.det.tick(e, now)
	var msg []byte
	if e.OnTick != nil {
		msg, _ = json.Marshal(e.snapshot(now, totD, totU))
	}
	e.mu.Unlock()
	if msg != nil {
		e.OnTick(msg)
	}
}

// target ist der Name, unter dem Datenmengen je Ziel gezählt werden.
func (c *Conn) target() string {
	switch {
	case c.Scope == "lan" || c.Scope == "multicast":
		return "Home network"
	case c.Org != "":
		return c.Org
	case c.Host != "":
		return c.Host
	}
	return c.Raw.R.Addr().String()
}

type cOut struct {
	ID   string `json:"id"`
	App  string `json:"app"`
	PID  uint32 `json:"pid"`
	P    string `json:"p"`
	L    string `json:"l"`
	LP   uint16 `json:"lp"`
	R    string `json:"r"`
	RP   uint16 `json:"rp"`
	Host string `json:"host,omitempty"`
	Src  string `json:"src,omitempty"`
	CC   string `json:"cc,omitempty"`
	Org  string `json:"org,omitempty"`
	ASN  uint32 `json:"asn,omitempty"`
	Sc   string `json:"sc"`
	St   string `json:"st"`
	Use  string `json:"use,omitempty"`
	In   bool   `json:"in,omitempty"`
	Cast bool   `json:"bc,omitempty"`
	Bad  bool   `json:"bad,omitempty"`
	Dn   uint64 `json:"dn"`
	Up   uint64 `json:"up"`
	RD   uint64 `json:"rd"`
	RU   uint64 `json:"ru"`
	T    int64  `json:"t"`
	X    bool   `json:"x,omitempty"`
}

type aOut struct {
	Key     string   `json:"key"`
	Name    string   `json:"name"`
	Path    string   `json:"path"`
	Exe     string   `json:"exe"`
	Company string   `json:"company,omitempty"`
	Signed  int      `json:"signed"`
	Svc     []string `json:"svc,omitempty"`
	Dn      uint64   `json:"dn"`
	Up      uint64   `json:"up"`
	RD      uint64   `json:"rd"`
	RU      uint64   `json:"ru"`
	Spark   []uint64 `json:"spark"`
	PIDs    []uint32 `json:"pids"`
	First   int64    `json:"first"`
	Trusted bool     `json:"trusted,omitempty"`
	Blocked string   `json:"blocked,omitempty"` // "", "alles", "teils"
	Icon    bool     `json:"icon,omitempty"`
}

func (e *Engine) snapshot(now time.Time, d, u uint64) map[string]any {
	cs := make([]cOut, 0, len(e.conns))
	for _, c := range e.conns {
		if c.Scope == "loopback" && !e.st.Settings.Loopback {
			continue
		}
		if c.Scope == "none" {
			continue
		}
		cs = append(cs, cOut{ID: c.ID, App: c.App, PID: c.Raw.PID, P: c.Raw.Proto, L: c.Raw.L.Addr().String(), LP: c.Raw.L.Port(), R: c.Raw.R.Addr().String(), RP: c.Raw.R.Port(),
			Host: c.Host, Src: c.HostSrc, CC: c.CC, Org: c.Org, ASN: c.ASN, Sc: c.Scope, St: c.Raw.State, Use: c.Purpose, In: c.In, Cast: c.Cast, Bad: c.Threat,
			Dn: c.Dn, Up: c.Up, RD: c.RDn, RU: c.RUp, T: c.First.Unix(), X: !c.Closed.IsZero()})
	}
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].T != cs[j].T {
			return cs[i].T > cs[j].T
		}
		return cs[i].ID < cs[j].ID
	})
	as := make([]aOut, 0, len(e.apps))
	for _, a := range e.apps {
		o := aOut{Key: a.Key, Name: a.Name, Path: a.Path, Exe: baseName(a.Path), Company: a.File.Company, Signed: a.File.Signed, Svc: a.Services, Dn: a.Dn, Up: a.Up, RD: a.RDn, RU: a.RUp,
			Spark: a.Spark, PIDs: []uint32{}, Icon: a.File.Icon != "", Blocked: e.blockState(a.Path)}
		if a.Path == "" {
			o.Exe = a.Name
		}
		for p := range a.PIDs {
			o.PIDs = append(o.PIDs, p)
		}
		sort.Slice(o.PIDs, func(i, j int) bool { return o.PIDs[i] < o.PIDs[j] })
		if m := e.st.Apps[a.Key]; m != nil {
			o.First, o.Trusted = m.First, m.Trusted
		}
		as = append(as, o)
	}
	sort.Slice(as, func(i, j int) bool { return as[i].Key < as[j].Key })
	unread, worst := 0, -1
	for _, a := range e.st.Alerts {
		if !a.Read {
			unread++
			worst = max(worst, a.Sev)
		}
	}
	fwOn, known := true, false
	for _, p := range e.profiles {
		if p.Active {
			known = true
			fwOn = fwOn && p.On
		}
	}
	return map[string]any{"t": now.Unix(), "dn": d, "up": u, "conns": cs, "apps": as, "unread": unread, "worst": worst,
		"alertRev": e.alertRev, "fwRev": e.fwRev, "fwOn": fwOn, "fwKnown": known, "lock": e.lockdown(), "blockedN": len(e.blocked), "learn": e.learning(now)}
}

func (e *Engine) learning(now time.Time) int64 {
	return max(0, e.st.Born+learnSeconds-now.Unix())
}

func samePath(a, b string) bool { return strings.EqualFold(filepath.Clean(a), filepath.Clean(b)) }
