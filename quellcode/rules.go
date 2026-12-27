package main

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
)

const (
	ruleGroup  = "Net Watch"
	rulePrefix = "Net Watch: "
	lockName   = "Net Watch: Lockdown"
	lockOld    = "Net Watch: Internet-Stopp" // bis 1.0.1
)

func ruleKey(r Rule) string {
	h := fnv.New64a()
	fmt.Fprintf(h, "%s|%s|%s|%s|%v|%v|%s|%s|%s|%s|%d", r.Name, strings.ToLower(r.App), r.Service, r.Package, r.Out, r.Block, r.Proto, r.LocalPorts, r.RemotePorts, r.Remote, r.Profiles)
	return fmt.Sprintf("%x", h.Sum64())
}

// Alle öffentlichen Adressen, also alles außer Heimnetz, Loopback und Multicast.
const internetRanges = "1.0.0.0-9.255.255.255,11.0.0.0-100.63.255.255,100.128.0.0-126.255.255.255,128.0.0.0-169.253.255.255," +
	"169.255.0.0-172.15.255.255,172.32.0.0-192.167.255.255,192.169.0.0-223.255.255.255,2000::-3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"

// RuleReq beschreibt eine Regel so, wie der Regelsatz-Editor sie formuliert.
type RuleReq struct {
	Name    string   `json:"name"`
	Block   bool     `json:"block"`
	App     string   `json:"app"`   // Pfad oder "" für alle
	Dir     string   `json:"dir"`   // out, in, both
	Where   string   `json:"where"` // any, internet, lan, addr, org
	Addrs   []string `json:"addrs"`
	ASN     uint32   `json:"asn"`
	Proto   string   `json:"proto"` // "", TCP, UDP
	Ports   string   `json:"ports"`
	Minutes int      `json:"minutes"` // 0 = dauerhaft
}

var portRe = regexp.MustCompile(`^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$`)

func checkPorts(s string) error {
	if s == "" {
		return nil
	}
	if !portRe.MatchString(s) {
		return fmt.Errorf("Enter ports as a number, list or range, for example 443 or 80,443 or 5000-5010")
	}
	for _, p := range strings.Split(s, ",") {
		a, b, r := strings.Cut(p, "-")
		x, _ := strconv.Atoi(a)
		y := x
		if r {
			y, _ = strconv.Atoi(b)
		}
		if x < 1 || y > 65535 || y < x {
			return fmt.Errorf("Port %s does not exist. Use 1 to 65535", p)
		}
	}
	return nil
}

func normAddr(s string) (string, error) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String(), nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String(), nil
	}
	if a, b, ok := strings.Cut(s, "-"); ok {
		x, e1 := netip.ParseAddr(strings.TrimSpace(a))
		y, e2 := netip.ParseAddr(strings.TrimSpace(b))
		if e1 == nil && e2 == nil && x.Is4() == y.Is4() && !y.Less(x) {
			return x.String() + "-" + y.String(), nil
		}
	}
	return "", fmt.Errorf("“%s” is not a valid IP address", s)
}

// build übersetzt die Anfrage in eine oder zwei Windows-Regeln.
func (e *Engine) build(q RuleReq) ([]Rule, error) {
	q.Ports = strings.ReplaceAll(q.Ports, " ", "")
	if err := checkPorts(q.Ports); err != nil {
		return nil, err
	}
	remote := "*"
	switch q.Where {
	case "", "any":
	case "internet":
		remote = internetRanges
	case "lan":
		remote = "LocalSubnet"
	case "addr":
		var l []string
		for _, a := range q.Addrs {
			if strings.TrimSpace(a) == "" {
				continue
			}
			n, err := normAddr(a)
			if err != nil {
				return nil, err
			}
			l = append(l, n)
		}
		if len(l) == 0 {
			return nil, fmt.Errorf("Enter the address this rule should apply to")
		}
		remote = strings.Join(l, ",")
	case "org":
		l := e.geo.Ranges(q.ASN)
		if len(l) == 0 {
			return nil, fmt.Errorf("No address ranges are known for this provider")
		}
		if len(l) > 1000 {
			return nil, fmt.Errorf("This provider has %d address ranges, too many for one rule. Block the single address instead", len(l))
		}
		remote = strings.Join(l, ",")
	default:
		return nil, fmt.Errorf("Unknown destination")
	}
	if q.App == "" && remote == "*" && q.Ports == "" {
		return nil, fmt.Errorf("This rule would apply to everything. Choose a program, a destination or a port. To block everything, use Lockdown")
	}
	if q.App != "" && !strings.EqualFold(q.App, "System") && !strings.ContainsAny(q.App, `\/`) {
		return nil, fmt.Errorf("The file path of this program is unknown, so the firewall cannot identify it")
	}
	proto := q.Proto
	if q.Ports != "" && proto == "" {
		proto = "TCP"
	}
	name := strings.TrimSpace(strings.ReplaceAll(q.Name, "|", " "))
	if name == "" {
		name = "Rule"
	}
	name = rulePrefix + strings.TrimPrefix(name, rulePrefix)
	mk := func(out bool) Rule {
		r := Rule{Name: name, Desc: "Created with Net Watch", App: q.App, Out: out, Block: q.Block, On: true, Proto: proto, Remote: remote, Profiles: 0x7fffffff, Group: ruleGroup, Mine: true}
		if q.Ports != "" {
			if out {
				r.RemotePorts = q.Ports
			} else {
				r.LocalPorts = q.Ports
			}
		}
		return r
	}
	var out []Rule
	if q.Dir != "in" {
		out = append(out, mk(true))
	}
	if q.Dir != "out" {
		out = append(out, mk(false))
	}
	// Windows löscht Regeln nach Namen, deshalb muss jeder Name einmalig sein
	used := map[string]bool{}
	for _, r := range e.rules {
		used[r.Name] = true
	}
	for i := range out {
		base := out[i].Name
		if len(out) == 2 {
			base += map[bool]string{true: " (outbound)", false: " (inbound)"}[out[i].Out]
		}
		n := base
		for k := 2; used[n]; k++ {
			n = fmt.Sprintf("%s %d", base, k)
		}
		used[n] = true
		out[i].Name = n
		out[i].Key = ruleKey(out[i])
	}
	return out, nil
}

// command zeigt den gleichwertigen Befehl für die Eingabeaufforderung.
func command(r Rule) string {
	s := `netsh advfirewall firewall add rule name="` + r.Name + `" dir=` + map[bool]string{true: "out", false: "in"}[r.Out] + ` action=` + map[bool]string{true: "block", false: "allow"}[r.Block]
	if r.App != "" {
		s += ` program="` + r.App + `"`
	}
	if r.Proto != "" {
		s += " protocol=" + r.Proto
	}
	if r.LocalPorts != "" {
		s += " localport=" + r.LocalPorts
	}
	if r.RemotePorts != "" {
		s += " remoteport=" + r.RemotePorts
	}
	if r.Remote != "*" {
		x := r.Remote
		if len(x) > 160 {
			x = x[:150] + "…"
		}
		s += " remoteip=" + x
	}
	return s
}

func (e *Engine) blockState(path string) string {
	if path == "" {
		return ""
	}
	st := ""
	for _, r := range e.rules {
		if r.On && r.Block && r.Out && r.App != "" && samePath(r.App, path) {
			if r.Remote == "*" && r.RemotePorts == "" && r.Proto == "" {
				return "alles"
			}
			st = "teils"
		}
	}
	return st
}

func isLock(n string) bool {
	return strings.HasPrefix(n, lockName) || strings.HasPrefix(n, lockOld)
}

func (e *Engine) lockdown() bool {
	for _, r := range e.rules {
		if r.On && isLock(r.Name) {
			return true
		}
	}
	return false
}

func portMatch(spec string, p uint16) bool {
	if spec == "" || spec == "*" {
		return true
	}
	for _, s := range strings.Split(spec, ",") {
		a, b, r := strings.Cut(strings.TrimSpace(s), "-")
		x, err := strconv.Atoi(a)
		if err != nil {
			continue // Schlüsselwörter wie RPC
		}
		y := x
		if r {
			y, _ = strconv.Atoi(b)
		}
		if int(p) >= x && int(p) <= y {
			return true
		}
	}
	return false
}

type Exposure struct {
	Level string `json:"level"` // lokal, geschuetzt, lan, offen, unbekannt
	Why   string `json:"why"`
}

// exposure schätzt anhand der Regeln, wer einen lauschenden Port erreicht.
func (e *Engine) exposure(l *Conn) Exposure {
	if scopeOf(l.Raw.L.Addr()) == "loopback" {
		return Exposure{"lokal", "Only programs on this PC can use this port."}
	}
	if !e.rulesOK || len(e.profiles) == 0 {
		return Exposure{"unbekannt", "The firewall rules could not be read."}
	}
	act, prof := false, 0
	inBlock := true
	for _, p := range e.profiles {
		if p.Active {
			prof |= p.ID
			act = act || p.On
			inBlock = inBlock && p.InBlock
		}
	}
	if prof != 0 && !act {
		return Exposure{"offen", "The firewall is off, so any device on the network can connect."}
	}
	a := e.apps[l.App]
	var allow *Rule
	for i := range e.rules {
		r := &e.rules[i]
		if r.Out || !r.On || r.Package != "" || r.Profiles&prof == 0 && prof != 0 {
			continue
		}
		if r.Proto != "" && r.Proto != l.Raw.Proto || !portMatch(r.LocalPorts, l.Raw.L.Port()) {
			continue
		}
		if r.App != "" {
			if strings.EqualFold(r.App, "System") {
				if l.Raw.PID != 4 {
					continue
				}
			} else if a == nil || a.Path == "" || !samePath(r.App, a.Path) {
				continue
			}
		}
		if r.Service != "" && r.Service != "*" && !has(e.procs[l.Raw.PID].info.Services, r.Service) {
			continue
		}
		if r.Block {
			if r.Remote == "*" {
				return Exposure{"geschuetzt", "Blocked by “" + r.Name + "”."}
			}
			continue
		}
		if allow == nil || allow.Remote != "*" && r.Remote == "*" {
			allow = r
		}
	}
	if allow != nil {
		if allow.Remote == "*" {
			return Exposure{"offen", "Allowed by “" + allow.Name + "”. Reachable from the internet only if your router also forwards the port."}
		}
		return Exposure{"lan", "Allowed for certain senders by “" + allow.Name + "”."}
	}
	if !inBlock {
		return Exposure{"offen", "Your network profile allows inbound connections without a rule."}
	}
	return Exposure{"geschuetzt", "No rule allows access from outside, so the firewall rejects it."}
}

func expandEnv(p string) string {
	return regexp.MustCompile(`%([^%]+)%`).ReplaceAllStringFunc(p, func(m string) string {
		if v := os.Getenv(m[1 : len(m)-1]); v != "" {
			return v
		}
		return m
	})
}
