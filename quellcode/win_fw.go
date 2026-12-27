//go:build windows

package main

import (
	"fmt"
	"runtime"
	"strings"
	"unsafe"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows"
)

// fwWorker führt alle COM-Aufrufe zur Windows-Firewall in einem festen
// Thread aus, weil COM an Threads gebunden ist.
type fwWorker struct {
	jobs    chan func()
	initErr error
	policy  *ole.IDispatch
	names   map[string]string
}

func newFwWorker() *fwWorker {
	f := &fwWorker{jobs: make(chan func()), names: map[string]string{}}
	go func() {
		runtime.LockOSThread()
		_ = ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED)
		u, err := oleutil.CreateObject("HNetCfg.FwPolicy2")
		if err == nil {
			f.policy, err = u.QueryInterface(ole.IID_IDispatch)
		}
		f.initErr = err
		for j := range f.jobs {
			j()
		}
	}()
	return f
}

func (f *fwWorker) do(fn func() error) (err error) {
	done := make(chan struct{})
	f.jobs <- func() {
		defer close(done)
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("Firewall interface: %v", r)
			}
		}()
		if f.initErr != nil {
			err = fmt.Errorf("Windows Firewall cannot be reached: %v", f.initErr)
			return
		}
		err = fn()
	}
	<-done
	return fwErr(err)
}

func fwErr(err error) error {
	if err == nil {
		return nil
	}
	if oe, ok := err.(*ole.OleError); ok {
		code := uint32(oe.Code())
		if s, ok := oe.SubError().(ole.EXCEPINFO); ok && code == 0x80020009 {
			code = s.SCODE()
		}
		switch code {
		case 0x80070005:
			return errNeedAdmin
		case 0x80070057, 0xD000000D:
			return fmt.Errorf("Windows rejected the rule. Check the addresses and ports")
		}
		return fmt.Errorf("Windows Firewall reports error %08x", code)
	}
	return err
}

func (f *fwWorker) str(d *ole.IDispatch, n string) string {
	v, err := oleutil.GetProperty(d, n)
	if err != nil {
		return ""
	}
	defer v.Clear()
	if v.VT != ole.VT_BSTR || v.Val == 0 {
		return ""
	}
	return v.ToString()
}

func (f *fwWorker) num(d *ole.IDispatch, n string, p ...interface{}) int {
	v, err := oleutil.GetProperty(d, n, p...)
	if err != nil {
		return -1
	}
	defer v.Clear()
	if v.VT == ole.VT_BOOL {
		if v.Val&0xffff != 0 {
			return 1
		}
		return 0
	}
	return int(int32(v.Val))
}

var pLoadIndirect = windows.NewLazySystemDLL("shlwapi.dll").NewProc("SHLoadIndirectString")

// resolve übersetzt Verweise wie "@FirewallAPI.dll,-28502" in Klartext.
func (f *fwWorker) resolve(s string) string {
	if !strings.HasPrefix(s, "@") {
		return s
	}
	if v, ok := f.names[s]; ok {
		return v
	}
	out := s
	p, err := windows.UTF16PtrFromString(s)
	var b [512]uint16
	if err == nil {
		if r, _, _ := pLoadIndirect.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&b[0])), 512, 0); r == 0 {
			out = windows.UTF16ToString(b[:])
		}
	}
	f.names[s] = out
	return out
}

func protoName(n int) string {
	switch n {
	case 256, -1:
		return ""
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 1:
		return "ICMPv4"
	case 58:
		return "ICMPv6"
	case 2:
		return "IGMP"
	case 47:
		return "GRE"
	}
	return fmt.Sprintf("Protocol %d", n)
}

func (f *fwWorker) read(d *ole.IDispatch) Rule {
	r := Rule{Name: f.resolve(f.str(d, "Name")), Desc: f.resolve(f.str(d, "Description")), App: f.str(d, "ApplicationName"), Service: f.str(d, "serviceName"),
		Package: f.str(d, "LocalAppPackageId"), Group: f.resolve(f.str(d, "Grouping")), LocalPorts: f.str(d, "LocalPorts"), RemotePorts: f.str(d, "RemotePorts"), Remote: f.str(d, "RemoteAddresses"),
		Proto: protoName(f.num(d, "Protocol")), Out: f.num(d, "Direction") == 2, Block: f.num(d, "Action") == 0, On: f.num(d, "Enabled") == 1, Profiles: f.num(d, "Profiles")}
	if strings.Contains(r.App, "%") {
		r.App = expandEnv(r.App)
	}
	if r.LocalPorts == "*" {
		r.LocalPorts = ""
	}
	if r.RemotePorts == "*" {
		r.RemotePorts = ""
	}
	if r.Remote == "" {
		r.Remote = "*"
	}
	r.Key = ruleKey(r)
	return r
}

func (f *fwWorker) each(fn func(d *ole.IDispatch) (stop bool, err error)) error {
	rv, err := oleutil.GetProperty(f.policy, "Rules")
	if err != nil {
		return err
	}
	rs := rv.ToIDispatch()
	defer rs.Release()
	ev, err := rs.GetProperty("_NewEnum")
	if err != nil {
		return err
	}
	defer ev.Clear()
	enum, err := ev.ToIUnknown().IEnumVARIANT(ole.IID_IEnumVariant)
	if err != nil {
		return err
	}
	defer enum.Release()
	for {
		v, n, err := enum.Next(1)
		if n == 0 || err != nil {
			return nil
		}
		d := v.ToIDispatch()
		if d == nil {
			_ = v.Clear()
			continue
		}
		stop, e := fn(d)
		_ = v.Clear()
		if stop || e != nil {
			return e
		}
	}
}

func (w *winPlatform) FwProfiles() (out []FwProfile, err error) {
	f := w.fw
	err = f.do(func() error {
		act := f.num(f.policy, "CurrentProfileTypes")
		if act < 0 {
			return fmt.Errorf("The firewall status cannot be read")
		}
		for _, p := range []FwProfile{{ID: 1, Name: "Domain"}, {ID: 2, Name: "Private"}, {ID: 4, Name: "Public"}} {
			p.Active = act&p.ID != 0
			// Nur ein sicher gelesenes „aus“ zählt als aus
			p.On = f.num(f.policy, "FirewallEnabled", int32(p.ID)) != 0
			p.InBlock = f.num(f.policy, "DefaultInboundAction", int32(p.ID)) == 0
			p.OutBlock = f.num(f.policy, "DefaultOutboundAction", int32(p.ID)) == 0
			out = append(out, p)
		}
		return nil
	})
	return
}

func (w *winPlatform) FwRules() (out []Rule, err error) {
	f := w.fw
	err = f.do(func() error {
		return f.each(func(d *ole.IDispatch) (bool, error) {
			out = append(out, f.read(d))
			return false, nil
		})
	})
	return
}

func (w *winPlatform) FwAdd(r Rule) error {
	if !w.admin {
		return errNeedAdmin
	}
	f := w.fw
	return f.do(func() error {
		u, err := oleutil.CreateObject("HNetCfg.FWRule")
		if err != nil {
			return err
		}
		defer u.Release()
		d, err := u.QueryInterface(ole.IID_IDispatch)
		if err != nil {
			return err
		}
		defer d.Release()
		proto := map[string]int32{"": 256, "TCP": 6, "UDP": 17}[r.Proto]
		dir, act := int32(1), int32(1)
		if r.Out {
			dir = 2
		}
		if r.Block {
			act = 0
		}
		type kv struct {
			k string
			v interface{}
		}
		// Reihenfolge zählt: Protokoll vor Ports
		set := []kv{{"Name", r.Name}, {"Description", r.Desc}, {"Protocol", proto}, {"Direction", dir}, {"Action", act}, {"Profiles", int32(r.Profiles)}, {"Grouping", r.Group}}
		if r.App != "" {
			set = append(set, kv{"ApplicationName", r.App})
		}
		if r.LocalPorts != "" {
			set = append(set, kv{"LocalPorts", r.LocalPorts})
		}
		if r.RemotePorts != "" {
			set = append(set, kv{"RemotePorts", r.RemotePorts})
		}
		if r.Remote != "" && r.Remote != "*" {
			set = append(set, kv{"RemoteAddresses", r.Remote})
		}
		set = append(set, kv{"Enabled", true})
		for _, x := range set {
			if _, err := oleutil.PutProperty(d, x.k, x.v); err != nil {
				return err
			}
		}
		rv, err := oleutil.GetProperty(f.policy, "Rules")
		if err != nil {
			return err
		}
		rs := rv.ToIDispatch()
		defer rs.Release()
		_, err = oleutil.CallMethod(rs, "Add", d)
		return err
	})
}

func (w *winPlatform) FwDelete(name string) error {
	if !w.admin {
		return errNeedAdmin
	}
	f := w.fw
	return f.do(func() error {
		rv, err := oleutil.GetProperty(f.policy, "Rules")
		if err != nil {
			return err
		}
		rs := rv.ToIDispatch()
		defer rs.Release()
		_, err = oleutil.CallMethod(rs, "Remove", name)
		return err
	})
}

func (w *winPlatform) FwSetOn(key string, on bool) error {
	if !w.admin {
		return errNeedAdmin
	}
	f := w.fw
	found := false
	err := f.do(func() error {
		return f.each(func(d *ole.IDispatch) (bool, error) {
			if f.read(d).Key != key {
				return false, nil
			}
			found = true
			_, err := oleutil.PutProperty(d, "Enabled", on)
			return true, err
		})
	})
	if err == nil && !found {
		return fmt.Errorf("This rule no longer exists")
	}
	return err
}

func (w *winPlatform) FwProfileOn(id int) error {
	if !w.admin {
		return errNeedAdmin
	}
	return w.fw.do(func() error {
		_, err := oleutil.PutProperty(w.fw.policy, "FirewallEnabled", int32(id), true)
		return err
	})
}

func (w *winPlatform) FwBackup(path string) error {
	if !w.admin {
		return errNeedAdmin
	}
	return cmdErr(hidden("netsh.exe", "advfirewall", "export", path))
}
