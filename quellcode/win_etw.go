//go:build windows

package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Echtzeit-Ereignisse aus Windows (ETW): Bytes je Prozess und DNS-Antworten.

var (
	advapi        = windows.NewLazySystemDLL("advapi32.dll")
	pStartTrace   = advapi.NewProc("StartTraceW")
	pControlTrace = advapi.NewProc("ControlTraceW")
	pEnableTrace  = advapi.NewProc("EnableTraceEx2")
	pOpenTrace    = advapi.NewProc("OpenTraceW")
	pProcessTrace = advapi.NewProc("ProcessTrace")
	pCloseTrace   = advapi.NewProc("CloseTrace")

	guidKernelNet = windows.GUID{Data1: 0x7DD42A49, Data2: 0x5329, Data3: 0x4832, Data4: [8]byte{0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88}}
	guidDNS       = windows.GUID{Data1: 0x1C95126E, Data2: 0x7EEA, Data3: 0x49A9, Data4: [8]byte{0xA3, 0xFE, 0xA3, 0x78, 0xB0, 0x3D, 0xDB, 0x4D}}
)

const etwName = "NetWatch-Monitor"

type traceProps struct {
	// WNODE_HEADER
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	Guid              windows.GUID
	ClientContext     uint32
	Flags             uint32
	// EVENT_TRACE_PROPERTIES
	BufSizeKB           uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadID      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
	name                [128]uint16
}

type traceLogfile struct { // EVENT_TRACE_LOGFILEW, 448 Byte auf x64
	LogFileName         *uint16
	LoggerName          *uint16
	CurrentTime         int64
	BuffersRead         uint32
	ProcessTraceMode    uint32
	currentEvent        [88]byte
	logfileHeader       [280]byte
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	_                   uint32
	EventRecordCallback uintptr
	IsKernelTrace       uint32
	_                   uint32
	Context             uintptr
}

type eventRecord struct {
	Size, HeaderType, Flags, Property uint16
	ThreadID, ProcessID               uint32
	TimeStamp                         int64
	ProviderID                        windows.GUID
	ID                                uint16
	Version, Channel, Level, Opcode   uint8
	Task                              uint16
	Keyword                           uint64
	Time                              uint64
	ActivityID                        windows.GUID
	BufferContext                     uint32
	ExtendedCount                     uint16
	UserLen                           uint16
	Extended                          uintptr
	UserData                          unsafe.Pointer
	UserContext                       uintptr
}

type etwSession struct {
	handle, trace uint64
}

func newProps() *traceProps {
	p := &traceProps{Flags: 0x00020000 /* WNODE_FLAG_TRACED_GUID */, ClientContext: 1, BufSizeKB: 64, MinimumBuffers: 16, MaximumBuffers: 128, LogFileMode: 0x100 /* REAL_TIME */, FlushTimer: 1}
	p.BufferSize = uint32(unsafe.Sizeof(*p))
	p.LoggerNameOffset = uint32(unsafe.Offsetof(p.name))
	return p
}

func startETW(w *winPlatform) (*etwSession, error) {
	name, _ := windows.UTF16PtrFromString(etwName)
	// Rest einer abgestürzten Sitzung aufräumen
	pControlTrace.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(newProps())), 1)
	s := &etwSession{}
	if r, _, _ := pStartTrace.Call(uintptr(unsafe.Pointer(&s.handle)), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(newProps()))); r != 0 {
		return nil, fmt.Errorf("Windows event tracing did not start (%v)", windows.Errno(r))
	}
	if r, _, _ := pEnableTrace.Call(uintptr(s.handle), uintptr(unsafe.Pointer(&guidKernelNet)), 1, 5, 0x30, 0, 0, 0); r != 0 {
		s.stop()
		return nil, fmt.Errorf("network events are not available (%v)", windows.Errno(r))
	}
	pEnableTrace.Call(uintptr(s.handle), uintptr(unsafe.Pointer(&guidDNS)), 1, 5, 0, 0, 0, 0)

	lf := &traceLogfile{LoggerName: name, ProcessTraceMode: 0x100 | 0x10000000}
	lf.EventRecordCallback = windows.NewCallback(func(r *eventRecord) uintptr {
		w.onEvent(r)
		return 0
	})
	h, _, e := pOpenTrace.Call(uintptr(unsafe.Pointer(lf)))
	if h == ^uintptr(0) {
		s.stop()
		return nil, fmt.Errorf("events cannot be read (%v)", e)
	}
	s.trace = uint64(h)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		hs := [1]uint64{s.trace}
		pProcessTrace.Call(uintptr(unsafe.Pointer(&hs[0])), 1, 0, 0) // blockiert bis zum Ende
		runtime.KeepAlive(lf)
	}()
	return s, nil
}

func (s *etwSession) stop() {
	name, _ := windows.UTF16PtrFromString(etwName)
	pControlTrace.Call(uintptr(s.handle), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(newProps())), 1)
	if s.trace != 0 {
		pCloseTrace.Call(uintptr(s.trace))
	}
}

func (w *winPlatform) onEvent(r *eventRecord) {
	if r.UserData == nil || r.UserLen == 0 {
		return
	}
	d := unsafe.Slice((*byte)(r.UserData), int(r.UserLen))
	if r.ProviderID == guidDNS {
		if r.ID == 3008 {
			w.onDNSEvent(r.ProcessID, d)
		}
		return
	}
	if r.ProviderID != guidKernelNet {
		return
	}
	w.mu.Lock()
	local := w.local
	w.mu.Unlock()
	if k, n, sent, ok := decodeNet(r.ID, d, local); ok {
		w.h.Traffic(k, n, sent)
	}
}

func (w *winPlatform) onDNSEvent(pid uint32, d []byte) {
	name, rest := utf16z(d)
	if len(rest) < 16 {
		return
	}
	typ, status := binary.LittleEndian.Uint32(rest), binary.LittleEndian.Uint32(rest[12:])
	if typ != 1 && typ != 28 {
		return
	}
	res, _ := utf16z(rest[16:])
	var ips []netip.Addr
	for _, p := range strings.Split(res, ";") {
		if a, err := netip.ParseAddr(strings.TrimSpace(p)); err == nil {
			ips = append(ips, a.Unmap())
		}
	}
	// 9003 = Name existiert nicht
	w.h.DNS(pid, name, ips, status != 9003)
}

func utf16z(b []byte) (string, []byte) {
	var u []uint16
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			return string(utf16.Decode(u)), b[i+2:]
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u)), nil
}
