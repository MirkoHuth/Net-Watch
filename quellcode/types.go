package main

import "net/netip"

type RawConn struct {
	Proto string // TCP oder UDP
	L, R  netip.AddrPort
	State string // LISTEN, ESTABLISHED, …
	PID   uint32
}

type FlowKey struct {
	Proto string
	L, R  netip.AddrPort
	PID   uint32 // nur bei UDP gesetzt
}

type ProcInfo struct {
	Path     string
	Name     string
	Services []string
}

type FileInfo struct {
	Desc, Company, Icon string
	Signed              int // 0 ungeprüft, 1 gültig, 2 keine Signatur, 3 ungültig
}

type FwProfile struct {
	ID       int    `json:"id"`
	Name     string `json:"name"`
	On       bool   `json:"on"`
	Active   bool   `json:"active"`
	InBlock  bool   `json:"inBlock"`
	OutBlock bool   `json:"outBlock"`
}

type Rule struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	Desc        string `json:"desc"`
	App         string `json:"app"`
	Service     string `json:"service"`
	Package     string `json:"package"`
	Out         bool   `json:"out"`
	Block       bool   `json:"block"`
	On          bool   `json:"on"`
	Proto       string `json:"proto"` // "", TCP, UDP, ICMP, …
	LocalPorts  string `json:"lports"`
	RemotePorts string `json:"rports"`
	Remote      string `json:"remote"`
	Profiles    int    `json:"profiles"`
	Group       string `json:"group"`
	Mine        bool   `json:"mine"`
	Expires     int64  `json:"expires"`
}

type BlockedEvent struct {
	App    string
	Out    bool
	Proto  string
	Local  netip.AddrPort
	Remote netip.AddrPort
	Port   uint16
}

// Hooks nimmt Ereignisse aus der Plattformschicht entgegen.
type Hooks struct {
	Traffic func(k FlowKey, bytes uint32, sent bool)
	DNS     func(pid uint32, name string, ips []netip.Addr, ok bool)
	Blocked func(BlockedEvent)
}

// Platform kapselt alles, was vom Betriebssystem kommt. Es gibt eine
// Windows-Umsetzung und eine Simulation (Demo-Modus, Tests).
type Platform interface {
	Info() map[string]any
	Start(h Hooks) (warnings []string)
	Stop()
	Conns() ([]RawConn, error)
	Proc(pid uint32) ProcInfo
	File(path string) FileInfo
	Gateway() (ip, mac string)
	Neighbors() map[string]string // MAC → IPv4 der Geräte im Heimnetz
	Kill(pid uint32) error
	CloseConn(c RawConn) error
	OpenPath(path string) error

	FwProfiles() ([]FwProfile, error)
	FwRules() ([]Rule, error)
	FwAdd(r Rule) error
	FwDelete(name string) error
	FwSetOn(key string, on bool) error
	FwProfileOn(id int) error
	FwBackup(path string) error

	AuditOn() bool
	SetAudit(on bool) error
	SetSniff(on bool) error
	Autostart() bool
	SetAutostart(on bool) error
}
