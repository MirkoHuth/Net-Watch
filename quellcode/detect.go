package main

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// In der ersten halben Stunde lernt Net Watch, was auf diesem PC normal ist.
const learnSeconds = 30 * 60

type detector struct {
	beacon  map[string][]int64
	beacAt  map[string]string // Schlüssel → App
	scan    map[string]map[string]int64
	dns     map[uint32]map[string]int64
	pend    map[string][]*Conn // warten auf Signaturprüfung
	fwOff   map[int]bool
	portsIn map[string]bool
	first   bool
}

func (d *detector) init() {
	d.beacon, d.scan, d.dns = map[string][]int64{}, map[string]map[string]int64{}, map[uint32]map[string]int64{}
	d.pend, d.fwOff, d.portsIn, d.first = map[string][]*Conn{}, map[int]bool{}, map[string]bool{}, true
}

func (e *Engine) alert(a Alert) {
	now := time.Now().Unix()
	if m := e.st.Apps[a.Path]; m != nil && m.Trusted && a.Sev < 3 {
		return
	}
	for _, o := range e.st.Alerts {
		if o.Dedup == a.Dedup && now-o.Last < 24*3600 {
			o.Count++
			o.Last = now
			return
		}
	}
	e.st.NextID++
	a.ID, a.Time, a.Last, a.Count = e.st.NextID, now, now, 1
	n := a
	e.st.Alerts = append([]*Alert{&n}, e.st.Alerts...)
	if len(e.st.Alerts) > 500 {
		e.st.Alerts = e.st.Alerts[:500]
	}
	e.alertRev++
	mode := e.st.Settings.Notify
	if e.OnAlert != nil && (mode == "alles" || mode == "wichtig" && a.Sev >= 2) {
		c := n
		go e.OnAlert(&c)
	}
}

func (c *Conn) label() string {
	if c.Host != "" {
		return c.Host
	}
	if c.Org != "" {
		return c.Raw.R.Addr().String() + " (" + c.Org + ")"
	}
	return c.Raw.R.Addr().String()
}

func (d *detector) newConn(e *Engine, c *Conn, now time.Time) {
	a := e.apps[c.App]
	if a == nil || c.Scope == "loopback" || c.Scope == "none" || c.Raw.State == "TIME_WAIT" {
		return
	}
	exe := strings.ToLower(baseName(a.Path))
	ext := c.Scope == "internet"
	port := c.Raw.R.Port()

	if c.Threat {
		e.alert(Alert{Sev: 3, Kind: "threat", App: a.Name, Path: a.Key, Remote: c.Raw.R.Addr().String(), Dedup: "threat|" + a.Key + "|" + c.Raw.R.Addr().String(),
			Title:  a.Name + " is talking to a reported address",
			Text:   c.label() + " is on a public blocklist for attacks, spam or malware.",
			Advice: "Block the address and scan the program for viruses. With torrents or game servers this can be a false alarm."})
	}
	if a.Path != "" && systemNames[exe] && !inWindows(a.Path) {
		e.alert(Alert{Sev: 3, Kind: "masquerade", App: a.Name, Path: a.Key, Dedup: "masq|" + a.Key,
			Title:  exe + " is running from the wrong place",
			Text:   "A program named like a Windows service is stored at " + a.Path + ". The original is always in the Windows folder. Malware disguises itself this way.",
			Advice: "Block the program now and run a full scan with Windows Security."})
	}
	if ext && !c.In {
		if why, ok := riskyPorts[port]; ok {
			e.alert(Alert{Sev: 2, Kind: "port", App: a.Name, Path: a.Key, Remote: c.Raw.R.Addr().String(), Dedup: fmt.Sprintf("port|%s|%d", a.Key, port),
				Title:  fmt.Sprintf("%s is using the suspicious port %d", a.Name, port),
				Text:   "Destination: " + c.label() + ". " + why,
				Advice: "If you did not expect this connection, block the address or the program."})
		}
		if n, ok := scriptHosts[exe]; ok {
			e.alert(Alert{Sev: 1, Kind: "script", App: a.Name, Path: a.Key, Remote: c.Raw.R.Addr().String(), Dedup: "script|" + a.Key + "|" + c.Org,
				Title:  n + " is connecting to the internet",
				Text:   "Destination: " + c.label() + ". Scripts, including malicious ones, use built-in Windows tools like this to download files.",
				Advice: "Harmless if you just started a script or an installation yourself."})
		}
	}
	if ext && c.In && c.Raw.Proto == "TCP" {
		e.alert(Alert{Sev: 2, Kind: "inbound", App: a.Name, Path: a.Key, Remote: c.Raw.R.Addr().String(), Dedup: fmt.Sprintf("in|%s|%d", a.Key, c.Raw.L.Port()),
			Title:  fmt.Sprintf("Access from the internet on port %d", c.Raw.L.Port()),
			Text:   c.label() + " opened a connection to " + a.Name + " on your PC.",
			Advice: "Normal for game servers, torrents or remote access. Otherwise close the port under Firewall, Open ports."})
	}
	if ext {
		m := e.st.Apps[a.Key]
		isNew := m == nil
		if isNew {
			m = &AppMem{First: now.Unix(), Name: a.Name, Path: a.Path}
			e.st.Apps[a.Key] = m
		}
		if a.fileDone {
			d.judge(e, a, c, isNew)
		} else if isNew {
			d.pend[a.Key] = append(d.pend[a.Key], c)
		}
		if c.CC != "" {
			if m.Countries == nil {
				m.Countries = map[string]bool{}
			}
			m.Countries[c.CC] = true
		}
	}

	// Regelmäßiges „Nach-Hause-Telefonieren“
	if ext && !c.In && c.Raw.Proto == "TCP" {
		k := a.Key + "|" + c.target() + fmt.Sprint("|", port)
		l := d.beacon[k]
		if n := len(l); n == 0 || now.Unix()-l[n-1] >= 5 {
			l = append(l, now.Unix())
			if len(l) > 12 {
				l = l[1:]
			}
			d.beacon[k] = l
			if iv, ok := regular(l); ok && a.File.Signed != 1 && a.fileDone {
				e.alert(Alert{Sev: 2, Kind: "beacon", App: a.Name, Path: a.Key, Remote: c.Raw.R.Addr().String(), Dedup: "beacon|" + k,
					Title:  a.Name + " calls out at a fixed interval",
					Text:   fmt.Sprintf("A new connection to %[2]s every %[1]s, with almost no variation. Update checks work this way, but so does malware waiting for commands. The program has no valid signature.", secs(iv), c.label()),
					Advice: "If you do not know the program, block it and check the file."})
			}
		}
	}

	// Scan: viele Ziele in kurzer Zeit
	if c.Raw.Proto == "TCP" && !c.In {
		d.scanAdd(e, a, "ports|"+a.Key+"|"+c.Raw.R.Addr().String(), fmt.Sprint(port), 25, now, func(n int) Alert {
			return Alert{Title: a.Name + " is scanning ports", Text: fmt.Sprintf("%d different ports on %s within one minute.", n, c.label())}
		})
		if c.Scope == "lan" {
			d.scanAdd(e, a, fmt.Sprintf("lan|%s|%d", a.Key, port), c.Raw.R.Addr().String(), 30, now, func(n int) Alert {
				return Alert{Title: a.Name + " is scanning your home network", Text: fmt.Sprintf("Contacted %d devices on port %d within one minute.", n, port)}
			})
		}
	}
}

func (d *detector) scanAdd(e *Engine, a *App, k, v string, limit int, now time.Time, mk func(int) Alert) {
	s := d.scan[k]
	if s == nil {
		s = map[string]int64{}
		d.scan[k] = s
	}
	s[v] = now.Unix()
	if len(s) < limit {
		return
	}
	for x, t := range s {
		if now.Unix()-t > 60 {
			delete(s, x)
		}
	}
	if len(s) >= limit {
		al := mk(len(s))
		al.Sev, al.Kind, al.App, al.Path, al.Dedup = 2, "scan", a.Name, a.Key, "scan|"+k
		al.Advice = "Normal for network scanners and smart home programs. Otherwise it may be a worm looking for more devices."
		e.alert(al)
	}
}

// regular prüft, ob Zeitpunkte auffallend gleichmäßig verteilt sind.
func regular(l []int64) (float64, bool) {
	if len(l) < 8 {
		return 0, false
	}
	var sum, sq float64
	n := float64(len(l) - 1)
	for i := 1; i < len(l); i++ {
		sum += float64(l[i] - l[i-1])
	}
	mean := sum / n
	for i := 1; i < len(l); i++ {
		x := float64(l[i]-l[i-1]) - mean
		sq += x * x
	}
	return mean, mean >= 10 && math.Sqrt(sq/n)/mean < 0.1
}

func secs(s float64) string {
	if s < 90 {
		return fmt.Sprintf("%.0f seconds", s)
	}
	return fmt.Sprintf("%.0f minutes", s/60)
}

func (d *detector) fileKnown(e *Engine, a *App) {
	l := d.pend[a.Key]
	delete(d.pend, a.Key)
	if len(l) > 0 {
		d.judge(e, a, l[0], true)
	}
}

// judge bewertet eine App anhand von Signatur und Speicherort.
func (d *detector) judge(e *Engine, a *App, c *Conn, isNew bool) {
	bad := a.File.Signed == 2 || a.File.Signed == 3
	if bad && !a.unsignedSeen {
		a.unsignedSeen = true
		if a.File.Signed == 3 {
			e.alert(Alert{Sev: 3, Kind: "signature", App: a.Name, Path: a.Key, Dedup: "sig|" + a.Key, Remote: c.Raw.R.Addr().String(),
				Title:  a.Name + " has an invalid signature",
				Text:   "The file " + a.Path + " was changed after it was signed, or its certificate is not trusted.",
				Advice: "Download the program again from its publisher and block this file until then."})
			return
		}
		if tempPath(a.Path) {
			e.alert(Alert{Sev: 2, Kind: "temp", App: a.Name, Path: a.Key, Dedup: "temp|" + a.Key, Remote: c.Raw.R.Addr().String(),
				Title:  "Unknown program in a temporary folder",
				Text:   a.Path + " is unsigned and is connecting to " + c.label() + ".",
				Advice: "It is often an installer. If you are not installing anything right now, block it."})
			return
		}
	}
	if !isNew || e.learning(time.Now()) > 0 || !e.st.Settings.AlertNewApp {
		return
	}
	sig := "Valid signature"
	sev := 0
	if a.File.Company != "" {
		sig += ", publisher as stated: " + strings.TrimSuffix(a.File.Company, ".")
	}
	if bad {
		sig, sev = "No digital signature, so its origin cannot be verified", 1
	} else if a.File.Signed == 0 {
		sig = "The signature could not be checked"
	}
	e.alert(Alert{Sev: sev, Kind: "new", App: a.Name, Path: a.Key, Dedup: "new|" + a.Key, Remote: c.Raw.R.Addr().String(),
		Title: a.Name + " is online for the first time", Text: "First destination: " + c.label() + ". " + sig + ".",
		Advice: "If you know the program, there is nothing to do."})
}

func inWindows(p string) bool {
	w := os.Getenv("SystemRoot")
	if w == "" {
		w = `C:\Windows`
	}
	return strings.HasPrefix(strings.ToLower(p), strings.ToLower(w)+`\`)
}

func tempPath(p string) bool {
	p = strings.ToLower(p)
	for _, s := range []string{`\temp\`, `\tmp\`, `\downloads\`, `\$recycle.bin\`, `\users\public\`} {
		if strings.Contains(p, s) {
			return true
		}
	}
	return false
}

func (d *detector) dnsFail(e *Engine, pid uint32, name string, now time.Time) {
	s := d.dns[pid]
	if s == nil {
		s = map[string]int64{}
		d.dns[pid] = s
	}
	s[name] = now.Unix()
	for k, t := range s {
		if now.Unix()-t > 120 {
			delete(s, k)
		}
	}
	if len(s) >= 40 {
		a := e.app(pid, now)
		e.alert(Alert{Sev: 1, Kind: "dns", App: a.Name, Path: a.Key, Dedup: "dns|" + a.Key,
			Title:  a.Name + " is looking up many names that do not exist",
			Text:   fmt.Sprintf("%d different names without a result in two minutes, most recently %s. Some malware looks for its control server this way.", len(s), name),
			Advice: "The usual cause is a network problem or an ad blocker on the network (Pi-hole, AdGuard)."})
	}
}

func (d *detector) profiles(e *Engine, ps []FwProfile) {
	for _, p := range ps {
		if p.Active && !p.On && !d.fwOff[p.ID] {
			e.alert(Alert{Sev: 3, Kind: "fwoff", App: "Windows Firewall", Dedup: "fwoff|" + p.Name,
				Title: "The firewall is off", Text: "The active network profile “" + p.Name + "” has no firewall protection.",
				Advice: "Turn it back on under Firewall. If another security suite brings its own firewall, this is intended."})
		}
		d.fwOff[p.ID] = p.Active && !p.On
	}
}

func (d *detector) ruleDiff(e *Engine, old, cur []Rule) {
	was := map[string]Rule{}
	for _, r := range old {
		was[r.Key] = r
	}
	is := map[string]bool{}
	var opened, weakened []string
	for _, r := range cur {
		is[r.Key] = true
		o, ok := was[r.Key]
		if !r.Out && !r.Block && r.On && r.Package == "" && (!ok || !o.On) {
			opened = append(opened, r.Name)
		}
		if ok && r.Block && o.On && !r.On {
			weakened = append(weakened, r.Name)
		}
	}
	for _, r := range old {
		if r.Block && r.On && !is[r.Key] {
			weakened = append(weakened, r.Name)
		}
	}
	list := func(l []string) string {
		sort.Strings(l)
		if len(l) > 4 {
			return strings.Join(l[:4], ", ") + fmt.Sprintf(" and %d more", len(l)-4)
		}
		return strings.Join(l, ", ")
	}
	day := time.Now().Format("2006-01-02")
	if len(opened) > 0 {
		e.alert(Alert{Sev: 1, Kind: "fwrule", App: "Windows Firewall", Dedup: "open|" + day + list(opened),
			Title: "Another program opened the firewall", Text: "New permission for inbound connections: " + list(opened) + ".",
			Advice: "Common right after an installation. Otherwise turn the rule off under Firewall."})
	}
	if len(weakened) > 0 {
		e.alert(Alert{Sev: 2, Kind: "fwrule", App: "Windows Firewall", Dedup: "weak|" + day + list(weakened),
			Title: "Block rules were removed outside Net Watch", Text: "Affected: " + list(weakened) + ".",
			Advice: "If this was not you, create the rules again and check which program was installed last."})
	}
}

func (d *detector) gateway(e *Engine, ip, mac string) {
	old := e.st.Gateway[ip]
	e.st.Gateway[ip] = mac
	if old != "" && old != mac {
		e.alert(Alert{Sev: 2, Kind: "gateway", App: "Network", Remote: ip, Dedup: "gw|" + ip + "|" + mac,
			Title: "Your router has a different hardware address", Text: ip + " now belongs to " + mac + ", previously " + old + ". On public Wi-Fi, someone can redirect traffic this way.",
			Advice: "Normal after replacing the router or on another network with the same address. Otherwise disconnect."})
	}
}

func (d *detector) tick(e *Engine, now time.Time) {
	limit := uint64(max(10, e.st.Settings.UploadMB)) << 20
	for _, a := range e.apps {
		if a.up5Sum < limit/4 {
			continue
		}
		m := e.st.Apps[a.Key]
		if m == nil {
			continue
		}
		if a.up5Sum > limit && a.up5Sum > 3*m.MaxUp5 && e.learning(now) == 0 {
			e.alert(Alert{Sev: 2, Kind: "upload", App: a.Name, Path: a.Key, Dedup: "up|" + a.Key,
				Title:  a.Name + " is uploading an unusual amount",
				Text:   fmt.Sprintf("%d MB in five minutes, previously %d MB at most.", a.up5Sum>>20, m.MaxUp5>>20),
				Advice: "Normal for cloud backups, video calls or sending files. Otherwise check where the data is going."})
		} else if a.up5Sum > m.MaxUp5 {
			m.MaxUp5 = a.up5Sum
		}
	}
	// Neue offene Ports
	if len(e.listen) == 0 {
		return
	}
	for _, l := range e.listen {
		if l.Raw.Proto != "TCP" || scopeOf(l.Raw.L.Addr()) == "loopback" {
			continue
		}
		p := l.Raw.L.Port()
		k := fmt.Sprintf("%s|%d", l.App, p)
		if d.portsIn[k] {
			continue
		}
		d.portsIn[k] = true
		// Dynamische Ports (RPC usw.) ändern sich bei jedem Start
		if d.first || p >= 49152 || e.learning(now) > 0 {
			continue
		}
		ex := e.exposure(l)
		if ex.Level != "offen" && ex.Level != "lan" {
			continue
		}
		a := e.apps[l.App]
		e.alert(Alert{Sev: 1, Kind: "listen", App: a.Name, Path: a.Key, Dedup: "listen|" + k,
			Title: fmt.Sprintf("%s opened port %d", a.Name, p), Text: "The program accepts connections from other devices. " + ex.Why,
			Advice: "If you do not need access from outside, close the port under Firewall, Open ports."})
	}
	d.first = false
	if now.Unix()%600 == 0 {
		for k, l := range d.beacon {
			if now.Unix()-l[len(l)-1] > 7200 {
				delete(d.beacon, k)
			}
		}
		for k, s := range d.scan {
			live := false
			for _, t := range s {
				live = live || now.Unix()-t <= 60
			}
			if !live {
				delete(d.scan, k)
			}
		}
		d.dns = map[uint32]map[string]int64{}
	}
}

// ---- Sperrliste (freiwillig) ----

const threatURL = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"

func parseThreats(r io.Reader) []netip.Prefix {
	var out []netip.Prefix
	s := bufio.NewScanner(r)
	for s.Scan() {
		t := strings.TrimSpace(s.Text())
		if t == "" || t[0] == '#' {
			continue
		}
		p, err := netip.ParsePrefix(t)
		if err != nil {
			a, err2 := netip.ParseAddr(t)
			if err2 != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		p = p.Masked()
		if p.Addr().Is4() && p.Bits() >= 8 && scopeOf(p.Addr()) == "internet" {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr().Less(out[j].Addr()) })
	return out
}

func (e *Engine) isThreat(ip netip.Addr) bool {
	if !e.st.Settings.Blocklist {
		return false
	}
	ip = ip.Unmap()
	i := sort.Search(len(e.threats), func(i int) bool { return ip.Less(e.threats[i].Addr()) })
	for j := i - 1; j >= 0 && j >= i-4; j-- {
		if e.threats[j].Contains(ip) {
			return true
		}
	}
	return false
}

func (e *Engine) loadThreats() error {
	file := filepath.Join(e.store.dir, "sperrliste.txt")
	fi, err := os.Stat(file)
	if err != nil || time.Since(fi.ModTime()) > 24*time.Hour {
		cl := &http.Client{Timeout: 30 * time.Second}
		resp, err := cl.Get(threatURL)
		if err == nil {
			b, rerr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
			resp.Body.Close()
			if resp.StatusCode == 200 && rerr == nil && len(parseThreats(strings.NewReader(string(b)))) > 100 {
				_ = os.MkdirAll(e.store.dir, 0o755)
				_ = os.WriteFile(file, b, 0o600)
			}
		}
	}
	f, err := os.Open(file)
	if err != nil {
		return fmt.Errorf("The blocklist could not be loaded. Check the internet connection")
	}
	defer f.Close()
	l := parseThreats(f)
	fi, _ = f.Stat()
	e.mu.Lock()
	e.threats, e.threatAt = l, fi.ModTime().Unix()
	e.mu.Unlock()
	return nil
}

func (e *Engine) threatLoop() {
	for {
		e.mu.Lock()
		on := e.st.Settings.Blocklist
		e.mu.Unlock()
		if on {
			_ = e.loadThreats()
		}
		select {
		case <-e.quit:
			return
		case <-time.After(6 * time.Hour):
		}
	}
}
