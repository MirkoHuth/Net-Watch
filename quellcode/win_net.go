//go:build windows

package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlp          = windows.NewLazySystemDLL("iphlpapi.dll")
	pTcpTable      = iphlp.NewProc("GetExtendedTcpTable")
	pUdpTable      = iphlp.NewProc("GetExtendedUdpTable")
	pSetTcpEntry   = iphlp.NewProc("SetTcpEntry")
	pIpNetTable    = iphlp.NewProc("GetIpNetTable")
	pGetBestRoute  = iphlp.NewProc("GetBestRoute")
	kernel32       = windows.NewLazySystemDLL("kernel32.dll")
	pUserGeoName   = kernel32.NewProc("GetUserDefaultGeoName")
	tcpStates      = []string{"", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "FIN_WAIT1", "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB"}
	errNeedAdmin   = fmt.Errorf("Net Watch needs administrator rights for this. Right-click it and choose Run as administrator")
	createNoWindow = uint32(0x08000000)
	_              = syscall.EINVAL
)

type winPlatform struct {
	h     Hooks
	admin bool
	etw   *etwSession
	fw    *fwWorker
	quit  chan struct{}

	mu       sync.Mutex
	local    map[netip.Addr]bool
	svcs     map[uint32][]string
	svcAt    time.Time
	drives   map[string]string
	sniffers []windows.Handle
	auditSub bool
	OnSNI    func(netip.Addr, string)
}

func newWinPlatform() *winPlatform {
	return &winPlatform{admin: windows.GetCurrentProcessToken().IsElevated(), quit: make(chan struct{}), local: map[netip.Addr]bool{}}
}

func (w *winPlatform) Info() map[string]any {
	host, _ := windows.ComputerName()
	return map[string]any{"admin": w.admin, "traffic": w.etw != nil, "demo": false, "home": homeCountry(), "host": host, "sniffOK": w.admin}
}

func homeCountry() string {
	if pUserGeoName.Find() != nil {
		return "DE"
	}
	var b [16]uint16
	pUserGeoName.Call(uintptr(unsafe.Pointer(&b[0])), 16)
	s := windows.UTF16ToString(b[:])
	if len(s) != 2 {
		return "DE"
	}
	return s
}

func (w *winPlatform) Start(h Hooks) []string {
	w.h = h
	var warn []string
	w.refreshLocal()
	go func() {
		for {
			select {
			case <-w.quit:
				return
			case <-time.After(10 * time.Second):
				w.refreshLocal()
			}
		}
	}()
	w.fw = newFwWorker()
	if w.admin {
		s, err := startETW(w)
		if err != nil {
			warn = append(warn, "Data volumes cannot be measured: "+err.Error())
		} else {
			w.etw = s
		}
		if w.AuditOn() {
			w.startAuditReader()
		}
	} else {
		warn = append(warn, "Without administrator rights, Net Watch can see connections but cannot measure data volumes or change firewall rules.")
	}
	return warn
}

func (w *winPlatform) Stop() {
	close(w.quit)
	if w.etw != nil {
		w.etw.stop()
	}
	_ = w.SetSniff(false)
}

func (w *winPlatform) refreshLocal() {
	m := map[netip.Addr]bool{}
	as, err := net.InterfaceAddrs()
	if err != nil {
		return
	}
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok {
			if x, ok := netip.AddrFromSlice(n.IP); ok {
				m[x.Unmap()] = true
			}
		}
	}
	w.mu.Lock()
	w.local = m
	w.mu.Unlock()
}

func extTable(p *windows.LazyProc, af, class uintptr) ([]byte, error) {
	size := uint32(1 << 16)
	for i := 0; i < 6; i++ {
		buf := make([]byte, size)
		r, _, _ := p.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, af, class, 0)
		if r == 0 {
			return buf, nil
		}
		if r != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			return nil, windows.Errno(r)
		}
		size += size / 4
	}
	return nil, windows.ERROR_INSUFFICIENT_BUFFER
}

func bePort(b []byte) uint16 { return binary.BigEndian.Uint16(b) }

func rows(buf []byte, size int, f func(r []byte)) {
	n := int(binary.LittleEndian.Uint32(buf))
	for i := 0; i < n; i++ {
		o := 4 + i*size
		if o+size > len(buf) {
			return
		}
		f(buf[o : o+size])
	}
}

func (w *winPlatform) Conns() ([]RawConn, error) {
	var out []RawConn
	le := binary.LittleEndian
	st := func(v uint32) string {
		if int(v) < len(tcpStates) {
			return tcpStates[v]
		}
		return "?"
	}
	a4 := func(b []byte) netip.Addr { return netip.AddrFrom4([4]byte(b[:4])) }
	a6 := func(b []byte) netip.Addr { return netip.AddrFrom16([16]byte(b[:16])).Unmap() }
	b, err := extTable(pTcpTable, windows.AF_INET, 5)
	if err != nil {
		return nil, err
	}
	rows(b, 24, func(r []byte) {
		out = append(out, RawConn{Proto: "TCP", State: st(le.Uint32(r)), L: netip.AddrPortFrom(a4(r[4:]), bePort(r[8:])), R: netip.AddrPortFrom(a4(r[12:]), bePort(r[16:])), PID: le.Uint32(r[20:])})
	})
	if b, err = extTable(pTcpTable, windows.AF_INET6, 5); err == nil {
		rows(b, 56, func(r []byte) {
			out = append(out, RawConn{Proto: "TCP", L: netip.AddrPortFrom(a6(r), bePort(r[20:])), R: netip.AddrPortFrom(a6(r[24:]), bePort(r[44:])), State: st(le.Uint32(r[48:])), PID: le.Uint32(r[52:])})
		})
	}
	if b, err = extTable(pUdpTable, windows.AF_INET, 1); err == nil {
		rows(b, 12, func(r []byte) {
			out = append(out, RawConn{Proto: "UDP", State: "LISTEN", L: netip.AddrPortFrom(a4(r), bePort(r[4:])), PID: le.Uint32(r[8:])})
		})
	}
	if b, err = extTable(pUdpTable, windows.AF_INET6, 1); err == nil {
		rows(b, 28, func(r []byte) {
			out = append(out, RawConn{Proto: "UDP", State: "LISTEN", L: netip.AddrPortFrom(a6(r), bePort(r[20:])), PID: le.Uint32(r[24:])})
		})
	}
	return out, nil
}

func (w *winPlatform) CloseConn(c RawConn) error {
	if c.Proto != "TCP" {
		return fmt.Errorf("UDP has no fixed connections. Block the destination instead")
	}
	if !c.L.Addr().Is4() || !c.R.Addr().Is4() {
		return fmt.Errorf("Windows can only close individual IPv4 connections. Block the destination instead")
	}
	if !w.admin {
		return errNeedAdmin
	}
	var r [20]byte
	binary.LittleEndian.PutUint32(r[0:], 12) // DELETE_TCB
	l, m := c.L.Addr().As4(), c.R.Addr().As4()
	copy(r[4:], l[:])
	binary.BigEndian.PutUint16(r[8:], c.L.Port())
	copy(r[12:], m[:])
	binary.BigEndian.PutUint16(r[16:], c.R.Port())
	if x, _, _ := pSetTcpEntry.Call(uintptr(unsafe.Pointer(&r[0]))); x != 0 {
		return fmt.Errorf("The connection could not be closed: %v", windows.Errno(x))
	}
	return nil
}

// Gateway liefert Adresse und MAC des Standard-Routers.
func (w *winPlatform) Gateway() (string, string) {
	var row [56]byte // MIB_IPFORWARDROW
	dst := binary.LittleEndian.Uint32([]byte{9, 9, 9, 9})
	if r, _, _ := pGetBestRoute.Call(uintptr(dst), 0, uintptr(unsafe.Pointer(&row[0]))); r != 0 {
		return "", ""
	}
	gw := netip.AddrFrom4([4]byte(row[12:16]))
	if !gw.IsPrivate() {
		return "", ""
	}
	size := uint32(1 << 14)
	buf := make([]byte, size)
	r, _, _ := pIpNetTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if r == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
		buf = make([]byte, size+4096)
		size = uint32(len(buf))
		r, _, _ = pIpNetTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	}
	if r != 0 {
		return "", ""
	}
	mac := ""
	rows(buf, 24, func(r []byte) { // index, physLen, phys[8], addr, type
		if netip.AddrFrom4([4]byte(r[16:20])) == gw && binary.LittleEndian.Uint32(r[4:]) == 6 && binary.LittleEndian.Uint32(r[20:]) != 2 {
			mac = net.HardwareAddr(r[8:14]).String()
		}
	})
	if mac == "00:00:00:00:00:00" {
		mac = ""
	}
	return gw.String(), mac
}

// Neighbors liest die ARP-Tabelle.
func (w *winPlatform) Neighbors() map[string]string {
	out := map[string]string{}
	size := uint32(1 << 16)
	buf := make([]byte, size)
	if r, _, _ := pIpNetTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0); r != 0 {
		return out
	}
	rows(buf, 24, func(r []byte) {
		a := netip.AddrFrom4([4]byte(r[16:20]))
		if binary.LittleEndian.Uint32(r[4:]) == 6 && binary.LittleEndian.Uint32(r[20:]) != 2 && a.IsPrivate() {
			out[net.HardwareAddr(r[8:14]).String()] = a.String()
		}
	})
	return out
}

// ---- TLS-Namen (SNI) mitlesen, freiwillig ----

func (w *winPlatform) SetSniff(on bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, s := range w.sniffers {
		_ = windows.Closesocket(s)
	}
	w.sniffers = nil
	if !on {
		return nil
	}
	if !w.admin {
		return errNeedAdmin
	}
	var last error
	for ip := range w.local {
		if !ip.Is4() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		s, err := windows.WSASocket(windows.AF_INET, windows.SOCK_RAW, 0, nil, 0, windows.WSA_FLAG_OVERLAPPED)
		if err != nil {
			last = err
			continue
		}
		if err = windows.Bind(s, &windows.SockaddrInet4{Addr: ip.As4()}); err == nil {
			v := uint32(3) // RCVALL_IPLEVEL: nur eigener Verkehr, kein Promiscuous-Modus
			var n uint32
			err = windows.WSAIoctl(s, 0x98000001, (*byte)(unsafe.Pointer(&v)), 4, nil, 0, &n, nil, 0)
		}
		if err != nil {
			last = err
			_ = windows.Closesocket(s)
			continue
		}
		w.sniffers = append(w.sniffers, s)
		go w.sniff(s)
	}
	if len(w.sniffers) == 0 {
		if last == nil {
			last = fmt.Errorf("no IPv4 network connection found")
		}
		return fmt.Errorf("TLS names cannot be read: %w", last)
	}
	return nil
}

func (w *winPlatform) sniff(s windows.Handle) {
	buf := make([]byte, 1<<16)
	var a sniReader
	for {
		b := windows.WSABuf{Len: uint32(len(buf)), Buf: &buf[0]}
		var n, fl uint32
		if err := windows.WSARecv(s, &b, 1, &n, &fl, nil, nil); err != nil {
			if err == windows.WSAEMSGSIZE {
				continue
			}
			return
		}
		if ip, name := a.packet(buf[:n]); name != "" && w.OnSNI != nil {
			w.OnSNI(ip, name)
		}
	}
}

// ---- Blockierte Verbindungen aus dem Sicherheitsprotokoll ----

func (w *winPlatform) devToDrive(p string) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.drives == nil {
		w.drives = map[string]string{}
		for c := 'A'; c <= 'Z'; c++ {
			d, _ := windows.UTF16PtrFromString(string(c) + ":")
			var b [512]uint16
			if n, _ := windows.QueryDosDevice(d, &b[0], 512); n > 0 {
				w.drives[strings.ToLower(windows.UTF16ToString(b[:]))] = string(c) + ":"
			}
		}
	}
	l := strings.ToLower(p)
	for dev, d := range w.drives {
		if strings.HasPrefix(l, dev+`\`) {
			return d + p[len(dev):]
		}
	}
	return p
}
