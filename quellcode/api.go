package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const appVersion = "1.0.2"

// Call ist die einzige Schnittstelle der Oberfläche zum Kern.
func (e *Engine) Call(method string, raw json.RawMessage) (any, error) {
	var p struct {
		Key     string   `json:"key"`
		ID      int64    `json:"id"`
		On      bool     `json:"on"`
		PID     uint32   `json:"pid"`
		Conn    string   `json:"conn"`
		Hours   int      `json:"hours"`
		Kind    string   `json:"kind"`
		Host    string   `json:"host"`
		Path    string   `json:"path"`
		Rule    RuleReq  `json:"rule"`
		Keys    []string `json:"keys"`
		Profile int      `json:"profile"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, err
		}
	}
	switch method {
	case "init":
		info := e.plat.Info()
		e.mu.Lock()
		defer e.mu.Unlock()
		info["version"] = appVersion
		info["warnings"] = e.warnings
		info["settings"] = e.st.Settings
		info["series"] = e.series
		info["born"] = e.st.Born
		info["dataDir"] = e.store.dir
		return info, nil

	case "alerts":
		e.mu.Lock()
		defer e.mu.Unlock()
		out := make([]Alert, 0, len(e.st.Alerts))
		for _, a := range e.st.Alerts {
			out = append(out, *a)
		}
		return out, nil
	case "alerts.read":
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, a := range e.st.Alerts {
			if p.ID == 0 || a.ID == p.ID {
				a.Read = true
			}
		}
		e.alertRev++
		return true, nil
	case "alerts.clear":
		e.mu.Lock()
		defer e.mu.Unlock()
		e.st.Alerts = nil
		e.alertRev++
		return true, nil
	case "app.trust":
		e.mu.Lock()
		defer e.mu.Unlock()
		m := e.st.Apps[p.Key]
		if m == nil {
			m = &AppMem{First: time.Now().Unix()}
			if a := e.apps[p.Key]; a != nil {
				m.Name, m.Path = a.Name, a.Path
			}
			e.st.Apps[p.Key] = m
		}
		m.Trusted = p.On
		return true, nil

	case "icons":
		e.mu.Lock()
		defer e.mu.Unlock()
		out := map[string]string{}
		for _, k := range p.Keys {
			if a := e.apps[k]; a != nil && a.File.Icon != "" {
				out[k] = a.File.Icon
			}
		}
		return out, nil

	case "usage":
		return e.usage(p.Hours), nil

	case "fw":
		e.mu.Lock()
		defer e.mu.Unlock()
		return map[string]any{"profiles": e.profiles, "rules": e.rules, "error": e.fwErr, "ok": e.rulesOK, "lock": e.lockdown()}, nil
	case "fw.preview":
		e.mu.Lock()
		defer e.mu.Unlock()
		r, err := e.build(p.Rule)
		if err != nil {
			return map[string]any{"error": err.Error()}, nil
		}
		var cmd []string
		for _, x := range r {
			cmd = append(cmd, command(x))
		}
		return map[string]any{"rules": r, "cmd": cmd, "hints": e.hints(p.Rule)}, nil
	case "fw.add":
		return e.addRules(p.Rule)
	case "fw.delete":
		e.mu.Lock()
		mine := false
		for _, r := range e.rules {
			mine = mine || r.Name == p.Key && r.Mine
		}
		e.mu.Unlock()
		if !mine {
			return nil, fmt.Errorf("Only rules created by Net Watch can be deleted. You can turn other rules off")
		}
		e.backup()
		if err := e.plat.FwDelete(p.Key); err != nil {
			return nil, err
		}
		e.mu.Lock()
		delete(e.st.Expiry, p.Key)
		e.mu.Unlock()
		e.refreshRules(true)
		return true, nil
	case "fw.toggle":
		e.backup()
		if err := e.plat.FwSetOn(p.Key, p.On); err != nil {
			return nil, err
		}
		e.refreshRules(true)
		return true, nil
	case "fw.profileOn":
		if err := e.plat.FwProfileOn(p.Profile); err != nil {
			return nil, err
		}
		pr, err := e.plat.FwProfiles()
		e.mu.Lock()
		if err == nil {
			e.profiles = pr
		}
		e.fwRev++
		e.mu.Unlock()
		return true, err
	case "fw.refresh":
		e.refreshRules(true)
		return true, nil
	case "fw.blockApp":
		return e.blockApp(p.Key, p.On)
	case "fw.lock":
		return e.setLock(p.On)
	case "fw.backup":
		f := filepath.Join(e.store.dir, "firewall-backup-"+time.Now().Format("2006-01-02_150405")+".wfw")
		_ = os.MkdirAll(e.store.dir, 0o755)
		if err := e.plat.FwBackup(f); err != nil {
			return nil, err
		}
		return f, nil

	case "ports":
		return e.ports(), nil
	case "blocked":
		e.mu.Lock()
		out := make([]blockedRow, 0, len(e.blocked))
		for _, b := range e.blocked {
			out = append(out, *b)
		}
		e.mu.Unlock()
		sort.Slice(out, func(i, j int) bool { return out[i].Last > out[j].Last })
		return map[string]any{"on": e.plat.AuditOn(), "rows": out}, nil
	case "audit":
		return true, e.plat.SetAudit(p.On)

	case "host.ips":
		e.mu.Lock()
		defer e.mu.Unlock()
		out := []string{}
		for ip, n := range e.names {
			if n.name == p.Host {
				out = append(out, ip.String())
			}
		}
		sort.Strings(out)
		return out, nil
	case "conn.close":
		e.mu.Lock()
		c := e.conns[p.Conn]
		e.mu.Unlock()
		if c == nil {
			return nil, fmt.Errorf("The connection no longer exists")
		}
		return true, e.plat.CloseConn(c.Raw)
	case "proc.kill":
		e.mu.Lock()
		pi := e.procs[p.PID].info
		e.mu.Unlock()
		if p.PID <= 4 || systemNames[strings.ToLower(baseName(pi.Path))] && inWindows(pi.Path) {
			return nil, fmt.Errorf("This is a Windows system process. Ending it can crash the PC")
		}
		if int(p.PID) == os.Getpid() {
			return nil, fmt.Errorf("This is Net Watch itself")
		}
		return true, e.plat.Kill(p.PID)
	case "open":
		if p.Path == "" {
			p.Path = e.store.dir
			_ = os.MkdirAll(p.Path, 0o755)
		}
		return true, e.plat.OpenPath(p.Path)

	case "settings":
		var q struct {
			Settings Settings `json:"settings"`
		}
		e.mu.Lock()
		old := e.st.Settings
		q.Settings = old
		if err := json.Unmarshal(raw, &q); err != nil {
			e.mu.Unlock()
			return nil, err
		}
		s := q.Settings
		s.UploadMB = min(max(s.UploadMB, 10), 100000)
		s.KeepDays = min(max(s.KeepDays, 1), 365)
		e.st.Settings = s
		e.mu.Unlock()
		var err error
		if s.Sniff != old.Sniff {
			if err = e.plat.SetSniff(s.Sniff); err != nil {
				s.Sniff = old.Sniff
			}
		}
		if s.Blocklist && !old.Blocklist {
			if err = e.loadThreats(); err != nil {
				s.Blocklist = false
			}
		}
		e.mu.Lock()
		e.st.Settings = s
		e.mu.Unlock()
		e.Save()
		if err != nil {
			return nil, err
		}
		return s, nil
	case "autostart":
		return true, e.plat.SetAutostart(p.On)
	case "status":
		e.mu.Lock()
		defer e.mu.Unlock()
		return map[string]any{"autostart": e.plat.Autostart(), "threats": len(e.threats), "threatAt": e.threatAt}, nil
	case "export":
		return e.export(p.Kind, p.Hours)
	case "wipe":
		e.mu.Lock()
		e.st.Hours, e.st.Hosts = map[int64]Usage{}, map[int64]Usage{}
		e.mu.Unlock()
		e.Save()
		return true, nil
	}
	return nil, fmt.Errorf("Unknown command %s", method)
}

func (e *Engine) hints(q RuleReq) []string {
	var h []string
	if e.firewallOff() {
		h = append(h, "Windows Firewall is off for the active network. The rule takes effect once you turn it on.")
	}
	exe := strings.ToLower(baseName(q.App))
	if q.Block && exe == "svchost.exe" {
		h = append(h, "Caution: This file runs many Windows services. Blocking it can break updates, clock sync and name lookup.")
	}
	if q.Block && (q.Where == "any" || q.Where == "internet" || q.Where == "") && (q.Ports == "53" || strings.Contains(","+q.Ports+",", ",53,")) {
		h = append(h, "Caution: Port 53 looks up names. Without it, no website will open.")
	}
	if !q.Block && q.Dir != "in" {
		out := false
		for _, p := range e.profiles {
			out = out || p.Active && p.OutBlock
		}
		if !out {
			h = append(h, "Outbound connections are already allowed on this PC. This rule only matters if you block outbound traffic by default.")
		}
	}
	if !q.Block && q.Dir != "out" && q.App == "" && q.Where != "lan" && q.Where != "addr" {
		h = append(h, "This opens the port for every program and every sender. It is safer to choose a program or limit it to the home network.")
	}
	if q.Where == "org" {
		h = append(h, "Large providers host many other services. Blocking one can also affect unrelated sites.")
	}
	if q.Where == "addr" && q.Block {
		h = append(h, "Web services change their addresses. If the destination appears under a new address, this rule will not cover it.")
	}
	for _, r := range e.rules {
		if !r.On || r.App == "" || !samePath(r.App, q.App) || r.Block == q.Block {
			continue
		}
		if r.Block && (q.Dir == "both" || r.Out == (q.Dir == "out")) {
			h = append(h, "This program is already blocked by “"+r.Name+"”. In Windows, block rules always override allow rules.")
			break
		}
	}
	return h
}

func (e *Engine) firewallOff() bool {
	for _, p := range e.profiles {
		if p.Active && !p.On {
			return true
		}
	}
	return false
}

func (e *Engine) backup() {
	// Vor der ersten Änderung des Tages den alten Stand sichern
	f := filepath.Join(e.store.dir, "firewall-backup-"+time.Now().Format("2006-01-02")+".wfw")
	if _, err := os.Stat(f); err == nil {
		return
	}
	_ = os.MkdirAll(e.store.dir, 0o755)
	_ = e.plat.FwBackup(f)
}

func (e *Engine) addRules(q RuleReq) (any, error) {
	e.mu.Lock()
	rs, err := e.build(q)
	e.mu.Unlock()
	if err != nil {
		return nil, err
	}
	e.backup()
	var names []string
	for _, r := range rs {
		if err := e.plat.FwAdd(r); err != nil {
			for _, n := range names {
				_ = e.plat.FwDelete(n)
			}
			return nil, err
		}
		names = append(names, r.Name)
	}
	if q.Minutes > 0 {
		e.mu.Lock()
		for _, n := range names {
			e.st.Expiry[n] = time.Now().Add(time.Duration(q.Minutes) * time.Minute).Unix()
		}
		e.mu.Unlock()
		e.Save()
	}
	e.refreshRules(true)
	return names, nil
}

func (e *Engine) blockApp(key string, on bool) (any, error) {
	e.mu.Lock()
	a := e.apps[key]
	var path, name string
	if a != nil {
		path, name = a.Path, a.Name
	} else if m := e.st.Apps[key]; m != nil {
		path, name = m.Path, m.Name
	}
	var mine, foreign []string
	for _, r := range e.rules {
		if path != "" && r.On && r.Block && r.App != "" && samePath(r.App, path) {
			if r.Mine {
				mine = append(mine, r.Name)
			} else {
				foreign = append(foreign, r.Name)
			}
		}
	}
	e.mu.Unlock()
	if path == "" {
		return nil, fmt.Errorf("The file path of this program is unknown, so the firewall cannot block it")
	}
	if on {
		return e.addRules(RuleReq{Name: "Block " + name, Block: true, App: path, Dir: "both", Where: "any"})
	}
	e.backup()
	for _, n := range mine {
		if err := e.plat.FwDelete(n); err != nil {
			return nil, err
		}
	}
	e.refreshRules(true)
	if len(mine) == 0 && len(foreign) > 0 {
		return nil, fmt.Errorf("The block rule “%s” was not created by Net Watch. Turn it off under Firewall", foreign[0])
	}
	return true, nil
}

func (e *Engine) setLock(on bool) (any, error) {
	if on {
		e.mu.Lock()
		off := e.firewallOff()
		e.mu.Unlock()
		if off {
			return nil, fmt.Errorf("Windows Firewall is off, so it cannot block anything. Turn it on under Firewall first")
		}
		e.backup()
		for _, out := range []bool{true, false} {
			r := Rule{Name: lockName + map[bool]string{true: " (outbound)", false: " (inbound)"}[out], Desc: "Blocks all network traffic. Lift it in Net Watch or delete this rule.", Out: out, Block: true, On: true, Remote: "*", Profiles: 0x7fffffff, Group: ruleGroup}
			if err := e.plat.FwAdd(r); err != nil {
				_ = e.plat.FwDelete(lockName + " (outbound)")
				return nil, err
			}
		}
	} else {
		e.mu.Lock()
		var l []string
		for _, r := range e.rules {
			if isLock(r.Name) {
				l = append(l, r.Name)
			}
		}
		e.mu.Unlock()
		for _, n := range l {
			if err := e.plat.FwDelete(n); err != nil {
				return nil, err
			}
		}
	}
	e.refreshRules(true)
	return true, nil
}

func (e *Engine) ports() []map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []map[string]any{}
	seen := map[string]int{}
	rank := map[string]int{"offen": 0, "lan": 1, "unbekannt": 2, "geschuetzt": 3, "lokal": 4}
	for _, l := range e.listen {
		ex := e.exposure(l)
		k := fmt.Sprintf("%s|%s|%d", l.App, l.Raw.Proto, l.Raw.L.Port())
		if i, ok := seen[k]; ok { // IPv4 und IPv6 zusammenfassen, das offenere zählt
			if rank[ex.Level] < rank[out[i]["level"].(string)] {
				out[i]["level"], out[i]["why"] = ex.Level, ex.Why
			}
			continue
		}
		seen[k] = len(out)
		out = append(out, map[string]any{"app": l.App, "proto": l.Raw.Proto, "port": l.Raw.L.Port(), "addr": l.Raw.L.Addr().String(), "use": l.Purpose, "level": ex.Level, "why": ex.Why, "pid": l.Raw.PID})
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := rank[out[i]["level"].(string)], rank[out[j]["level"].(string)]
		if a != b {
			return a < b
		}
		return out[i]["port"].(uint16) < out[j]["port"].(uint16)
	})
	return out
}

type useRow struct {
	Key  string `json:"key"`
	Name string `json:"name"`
	Dn   uint64 `json:"dn"`
	Up   uint64 `json:"up"`
}

func (e *Engine) usage(hours int) map[string]any {
	if hours <= 0 {
		hours = 24
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	type bucket struct {
		T  int64  `json:"t"`
		Dn uint64 `json:"dn"`
		Up uint64 `json:"up"`
	}
	var bs []bucket
	start := now.Truncate(time.Hour).Add(-time.Duration(hours-1) * time.Hour)
	next := func(t time.Time) time.Time { return t.Add(time.Hour) }
	if hours > 48 {
		y, m, d := now.Date()
		start = time.Date(y, m, d-hours/24+1, 0, 0, 0, 0, now.Location())
		next = func(t time.Time) time.Time { return t.AddDate(0, 0, 1) }
	}
	for t := start; !t.After(now); t = next(t) {
		bs = append(bs, bucket{T: t.Unix()})
	}
	sum := func(src map[int64]Usage, series bool) []useRow {
		tot := Usage{}
		for h, u := range src {
			t := h * 3600
			if t < start.Unix()-1800 {
				continue
			}
			i := sort.Search(len(bs), func(i int) bool { return bs[i].T > t+1800 }) - 1
			for k, v := range u {
				x := tot[k]
				tot[k] = [2]uint64{x[0] + v[0], x[1] + v[1]}
				if series && i >= 0 {
					bs[i].Dn += v[0]
					bs[i].Up += v[1]
				}
			}
		}
		out := make([]useRow, 0, len(tot))
		for k, v := range tot {
			n := k
			if m := e.st.Apps[k]; m != nil && series {
				n = m.Name
			}
			out = append(out, useRow{k, n, v[0], v[1]})
		}
		sort.Slice(out, func(i, j int) bool {
			if a, b := out[i].Dn+out[i].Up, out[j].Dn+out[j].Up; a != b {
				return a > b
			}
			return out[i].Key < out[j].Key
		})
		return out
	}
	apps := sum(e.st.Hours, true)
	hosts := sum(e.st.Hosts, false)
	return map[string]any{"buckets": bs, "apps": apps, "hosts": hosts, "daily": hours > 48}
}

func csvSafe(s string) string {
	// Verhindert, dass Tabellenprogramme fremde Namen als Formel ausführen
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (e *Engine) export(kind string, hours int) (any, error) {
	dir := filepath.Join(e.store.dir, "Export")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	rows := [][]string{}
	name := "Connections"
	if kind == "usage" {
		name = "Usage"
		rows = append(rows, []string{"Type", "Name", "Received (bytes)", "Sent (bytes)"})
		u := e.usage(hours)
		for _, x := range [][2]string{{"apps", "Program"}, {"hosts", "Destination"}} {
			for _, r := range u[x[0]].([]useRow) {
				rows = append(rows, []string{x[1], csvSafe(r.Name), fmt.Sprint(r.Dn), fmt.Sprint(r.Up)})
			}
		}
	} else {
		rows = append(rows, []string{"Since", "Program", "Path", "PID", "Protocol", "Direction", "Local", "Destination", "Name", "Country", "Provider", "Purpose", "Status", "Received (bytes)", "Sent (bytes)"})
		e.mu.Lock()
		for _, c := range e.conns {
			if c.Scope == "loopback" || c.Scope == "none" {
				continue
			}
			a := e.apps[c.App]
			dir := "outbound"
			if c.In {
				dir = "inbound"
			}
			if c.Cast {
				dir = "broadcast"
			}
			rows = append(rows, []string{c.First.Format("2006-01-02 15:04:05"), csvSafe(a.Name), a.Path, fmt.Sprint(c.Raw.PID), c.Raw.Proto, dir, c.Raw.L.String(), c.Raw.R.String(), csvSafe(c.Host), c.CC, csvSafe(c.Org), c.Purpose, c.Raw.State, fmt.Sprint(c.Dn), fmt.Sprint(c.Up)})
		}
		e.mu.Unlock()
		sort.Slice(rows[1:], func(i, j int) bool { return rows[i+1][0] < rows[j+1][0] })
	}
	f := filepath.Join(dir, name+"-"+time.Now().Format("2006-01-02_150405")+".csv")
	h, err := os.Create(f)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	_, _ = h.WriteString("\ufeff") // damit Excel die Umlaute erkennt
	w := csv.NewWriter(h)
	w.Comma = ';'
	if err := w.WriteAll(rows); err != nil {
		return nil, err
	}
	return f, nil
}
